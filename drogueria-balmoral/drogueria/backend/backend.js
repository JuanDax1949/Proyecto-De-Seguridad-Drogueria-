/**
 * Droguería Balmoral - Backend v3
 * ─────────────────────────────────────────────
 * Roles:   admin  → login + 2FA (TOTP) + CRUD completo
 *          usuario → login simple + inventario de solo lectura
 * Seguridad: contraseñas con bcrypt (cost 10)
 *            sesiones firmadas con token aleatorio (en memoria)
 *            TOTP RFC 6238 con otplib
 */

const express  = require('express');
const cors     = require('cors');
const mariadb  = require('mariadb');
const bcrypt   = require('bcrypt');
const { authenticator } = require('otplib');
const QRCode   = require('qrcode');
const crypto   = require('crypto');

const app  = express();
const PORT = process.env.PORT || 3000;
const BCRYPT_ROUNDS = 10;

authenticator.options = { window: 1 };

app.use(cors());
app.use(express.json());

// ── Pool MariaDB ─────────────────────────────────────────────
const pool = mariadb.createPool({
  host:            process.env.DB_HOST     || 'db',
  port:            parseInt(process.env.DB_PORT || '3306'),
  database:        process.env.DB_NAME     || 'balmoral_inventario',
  user:            process.env.DB_USER     || 'balmoral_user',
  password:        process.env.DB_PASSWORD || 'balmoral_pass',
  connectionLimit: 10,
  connectTimeout:  30000,
});

async function getConn() { return pool.getConnection(); }

// ── Sesiones en memoria ──────────────────────────────────────
// Map<token, { userId, rol, nombre, mfaCompleto, creadoEn }>
const sesiones = new Map();
const SESSION_TTL = 2 * 60 * 60 * 1000; // 2 horas

function crearSesion(userId, rol, nombre, mfaCompleto = false) {
  const token = crypto.randomBytes(32).toString('hex');
  sesiones.set(token, { userId, rol, nombre, mfaCompleto, creadoEn: Date.now() });
  return token;
}

function obtenerSesion(token) {
  if (!token) return null;
  const s = sesiones.get(token);
  if (!s) return null;
  if (Date.now() - s.creadoEn > SESSION_TTL) { sesiones.delete(token); return null; }
  return s;
}

// ── Middlewares de autorización ──────────────────────────────
function requireAuth(req, res, next) {
  const s = obtenerSesion(req.headers['x-session-token']);
  if (!s) return res.status(401).json({ error: 'No autenticado.' });
  // Admin debe haber completado 2FA
  if (s.rol === 'admin' && !s.mfaCompleto) {
    return res.status(403).json({ error: 'Complete el segundo factor.' });
  }
  req.sesion = s;
  next();
}

function requireAdmin(req, res, next) {
  const s = obtenerSesion(req.headers['x-session-token']);
  if (!s) return res.status(401).json({ error: 'No autenticado.' });
  if (s.rol !== 'admin') return res.status(403).json({ error: 'Solo el administrador puede realizar esta acción.' });
  if (!s.mfaCompleto)    return res.status(403).json({ error: 'Complete el segundo factor (2FA).' });
  req.sesion = s;
  next();
}

// ════════════════════════════════════════════════════════════
// SEED: crear usuarios por defecto con bcrypt al arrancar
// ════════════════════════════════════════════════════════════
async function seedUsuarios() {
  let conn;
  try {
    conn = await getConn();

    const defaults = [
      { usuario: 'admin',   pass: 'admin123',  rol: 'admin',   nombre: 'Administrador'   },
      { usuario: 'usuario', pass: 'user123',   rol: 'usuario', nombre: 'Usuario Lectura' },
    ];

    for (const u of defaults) {
      const rows = await conn.query('SELECT id, contrasena FROM usuarios WHERE usuario = ?', [u.usuario]);

      if (!rows.length) {
        // No existe: insertar con hash bcrypt
        const hash = await bcrypt.hash(u.pass, BCRYPT_ROUNDS);
        await conn.query(
          'INSERT INTO usuarios (usuario, contrasena, rol, nombre) VALUES (?, ?, ?, ?)',
          [u.usuario, hash, u.rol, u.nombre]
        );
        console.log(`✅ Usuario '${u.usuario}' creado con contraseña hasheada.`);
      } else if (rows[0].contrasena === '__HASH_ADMIN__' || rows[0].contrasena === '__HASH_USUARIO__') {
        // Placeholder del SQL: reemplazar con hash real
        const hash = await bcrypt.hash(u.pass, BCRYPT_ROUNDS);
        await conn.query('UPDATE usuarios SET contrasena = ?, nombre = ? WHERE usuario = ?', [hash, u.nombre, u.usuario]);
        console.log(`🔄 Contraseña de '${u.usuario}' hasheada con bcrypt.`);
      }
    }
  } catch (err) {
    console.error('[Seed]', err.message);
  } finally {
    if (conn) conn.release();
  }
}

// ════════════════════════════════════════════════════════════
// AUTH — PASO 1: Login (usuario + contraseña)
// ════════════════════════════════════════════════════════════
app.post('/api/auth/login', async (req, res) => {
  const { usuario, contrasena } = req.body;
  if (!usuario || !contrasena) {
    return res.status(400).json({ error: 'Usuario y contraseña son requeridos.' });
  }

  let conn;
  try {
    conn = await getConn();
    const rows = await conn.query(
      'SELECT id, usuario, contrasena, rol, nombre, totp_secret, totp_activo FROM usuarios WHERE usuario = ?',
      [usuario]
    );

    if (!rows.length) {
      return res.status(401).json({ error: 'Usuario o contraseña incorrectos.' });
    }

    const user = rows[0];

    // Verificar contraseña con bcrypt
    const coincide = await bcrypt.compare(contrasena, user.contrasena);
    if (!coincide) {
      return res.status(401).json({ error: 'Usuario o contraseña incorrectos.' });
    }

    if (user.rol === 'admin') {
      // Admin: crear sesión parcial y decidir paso 2FA
      const sessionToken = crearSesion(user.id, user.rol, user.nombre, false);

      if (!user.totp_activo || !user.totp_secret) {
        return res.json({ paso: 'setup_2fa', sessionToken, nombre: user.nombre });
      }
      return res.json({ paso: 'verificar_2fa', sessionToken, nombre: user.nombre });
    } else {
      // Usuario normal: sesión completa directamente (sin 2FA)
      const sessionToken = crearSesion(user.id, user.rol, user.nombre, true);
      return res.json({ paso: 'inventario', sessionToken, rol: user.rol, nombre: user.nombre });
    }
  } catch (err) {
    console.error('[Login]', err.message);
    res.status(500).json({ error: 'Error interno.' });
  } finally {
    if (conn) conn.release();
  }
});

// ════════════════════════════════════════════════════════════
// AUTH — PASO 2A: Generar QR (setup 2FA para admin)
// ════════════════════════════════════════════════════════════
app.get('/api/auth/2fa/setup', async (req, res) => {
  const s = obtenerSesion(req.headers['x-session-token']);
  if (!s || s.rol !== 'admin') return res.status(401).json({ error: 'No autorizado.' });

  let conn;
  try {
    conn = await getConn();
    const secret     = authenticator.generateSecret();
    const issuer     = process.env.TOTP_ISSUER || 'Drogueria Balmoral';
    const rows       = await conn.query('SELECT usuario FROM usuarios WHERE id = ?', [s.userId]);
    const account    = rows[0]?.usuario || 'admin';
    const otpauthUrl = authenticator.keyuri(account, issuer, secret);

    await conn.query(
      'UPDATE usuarios SET totp_secret = ?, totp_activo = 0 WHERE id = ?',
      [secret, s.userId]
    );

    const qrDataUrl = await QRCode.toDataURL(otpauthUrl, { width: 280, margin: 2 });
    res.json({ secret, qrDataUrl });
  } catch (err) {
    console.error('[2FA Setup]', err.message);
    res.status(500).json({ error: 'Error al generar QR.' });
  } finally {
    if (conn) conn.release();
  }
});

// ════════════════════════════════════════════════════════════
// AUTH — PASO 2B: Verificar token TOTP y completar sesión
// ════════════════════════════════════════════════════════════
app.post('/api/auth/2fa/verify', async (req, res) => {
  const s = obtenerSesion(req.headers['x-session-token']);
  if (!s || s.rol !== 'admin') return res.status(401).json({ error: 'No autorizado.' });

  const { token } = req.body;
  if (!token) return res.status(400).json({ error: 'Token requerido.' });

  let conn;
  try {
    conn = await getConn();
    const rows = await conn.query('SELECT totp_secret FROM usuarios WHERE id = ?', [s.userId]);

    if (!rows.length || !rows[0].totp_secret) {
      return res.status(400).json({ error: 'No hay secreto TOTP configurado.' });
    }

    const isValid = authenticator.verify({ token, secret: rows[0].totp_secret });
    if (!isValid) return res.status(401).json({ success: false, error: 'Token incorrecto o expirado.' });

    await conn.query('UPDATE usuarios SET totp_activo = 1 WHERE id = ?', [s.userId]);
    s.mfaCompleto = true;

    res.json({ success: true, rol: s.rol, nombre: s.nombre });
  } catch (err) {
    console.error('[2FA Verify]', err.message);
    res.status(500).json({ error: 'Error al verificar.' });
  } finally {
    if (conn) conn.release();
  }
});

// ── Logout ───────────────────────────────────────────────────
app.post('/api/auth/logout', (req, res) => {
  sesiones.delete(req.headers['x-session-token']);
  res.json({ message: 'Sesión cerrada.' });
});

// ── Me (verificar sesión) ────────────────────────────────────
app.get('/api/auth/me', (req, res) => {
  const s = obtenerSesion(req.headers['x-session-token']);
  if (!s) return res.status(401).json({ autenticado: false });
  if (s.rol === 'admin' && !s.mfaCompleto) return res.status(403).json({ autenticado: false, paso: 'verificar_2fa' });
  res.json({ autenticado: true, rol: s.rol, nombre: s.nombre });
});

// ════════════════════════════════════════════════════════════
// CRUD MEDICAMENTOS
// GET → requireAuth (admin + usuario)
// POST/PUT/DELETE → requireAdmin (solo admin con 2FA)
// ════════════════════════════════════════════════════════════
app.get('/api/medicamentos', requireAuth, async (req, res) => {
  const { q, categoria } = req.query;
  let conn;
  try {
    conn = await getConn();
    let sql = 'SELECT * FROM medicamentos WHERE 1=1';
    const params = [];

    if (q) {
      sql += ' AND (nombre LIKE ? OR descripcion LIKE ?)';
      params.push(`%${q}%`, `%${q}%`);
    }
    if (categoria) {
      sql += ' AND categoria = ?';
      params.push(categoria);
    }
    sql += ' ORDER BY nombre ASC';

    const rows = await conn.query(sql, params);
    res.json(rows);
  } catch { res.status(500).json({ error: 'Error al obtener medicamentos.' }); }
  finally { if (conn) conn.release(); }
});

app.get('/api/medicamentos/categorias', requireAuth, async (req, res) => {
  let conn;
  try {
    conn = await getConn();
    const rows = await conn.query('SELECT DISTINCT categoria FROM medicamentos WHERE categoria IS NOT NULL ORDER BY categoria');
    res.json(rows.map(r => r.categoria));
  } catch { res.status(500).json({ error: 'Error.' }); }
  finally { if (conn) conn.release(); }
});

app.get('/api/medicamentos/:id', requireAuth, async (req, res) => {
  let conn;
  try {
    conn = await getConn();
    const rows = await conn.query('SELECT * FROM medicamentos WHERE id = ?', [req.params.id]);
    if (!rows.length) return res.status(404).json({ error: 'No encontrado.' });
    res.json(rows[0]);
  } catch { res.status(500).json({ error: 'Error.' }); }
  finally { if (conn) conn.release(); }
});

app.post('/api/medicamentos', requireAdmin, async (req, res) => {
  const { nombre, descripcion, precio, stock, categoria } = req.body;
  if (!nombre || precio === undefined) return res.status(400).json({ error: 'nombre y precio son obligatorios.' });
  let conn;
  try {
    conn = await getConn();
    const r = await conn.query(
      'INSERT INTO medicamentos (nombre, descripcion, precio, stock, categoria) VALUES (?,?,?,?,?)',
      [nombre, descripcion || '', precio, stock || 0, categoria || '']
    );
    res.status(201).json({ id: Number(r.insertId), message: 'Creado.' });
  } catch (err) { res.status(500).json({ error: 'Error al crear.' }); }
  finally { if (conn) conn.release(); }
});

app.put('/api/medicamentos/:id', requireAdmin, async (req, res) => {
  const { nombre, descripcion, precio, stock, categoria } = req.body;
  let conn;
  try {
    conn = await getConn();
    const r = await conn.query(
      'UPDATE medicamentos SET nombre=?,descripcion=?,precio=?,stock=?,categoria=? WHERE id=?',
      [nombre, descripcion, precio, stock, categoria, req.params.id]
    );
    if (r.affectedRows === 0) return res.status(404).json({ error: 'No encontrado.' });
    res.json({ message: 'Actualizado.' });
  } catch { res.status(500).json({ error: 'Error al actualizar.' }); }
  finally { if (conn) conn.release(); }
});

app.delete('/api/medicamentos/:id', requireAdmin, async (req, res) => {
  let conn;
  try {
    conn = await getConn();
    const r = await conn.query('DELETE FROM medicamentos WHERE id=?', [req.params.id]);
    if (r.affectedRows === 0) return res.status(404).json({ error: 'No encontrado.' });
    res.json({ message: 'Eliminado.' });
  } catch { res.status(500).json({ error: 'Error al eliminar.' }); }
  finally { if (conn) conn.release(); }
});

app.get('/api/health', (req, res) => res.json({ status: 'ok' }));

// ── Arranque ─────────────────────────────────────────────────
async function iniciar() {
  // Esperar a que MariaDB esté lista
  let intentos = 0;
  while (intentos < 15) {
    try {
      const c = await getConn();
      c.release();
      break;
    } catch {
      intentos++;
      console.log(`⏳ Esperando MariaDB... (${intentos}/15)`);
      await new Promise(r => setTimeout(r, 3000));
    }
  }

  await seedUsuarios();

  app.listen(PORT, () => {
    console.log(`✅ Balmoral API en puerto ${PORT}`);
    console.log(`   Roles: admin (2FA+CRUD) | usuario (lectura)`);
    console.log(`   Bcrypt rounds: ${BCRYPT_ROUNDS}`);
  });
}

iniciar();

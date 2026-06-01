-- ============================================================
-- Droguería Balmoral - Esquema v3
-- Roles: admin (2FA + CRUD) | usuario (solo lectura)
-- Contraseñas hasheadas con bcrypt
-- ============================================================

CREATE DATABASE IF NOT EXISTS balmoral_inventario;
USE balmoral_inventario;

-- ------------------------------------------------------------
-- Tabla: usuarios
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS usuarios (
    id           INT AUTO_INCREMENT PRIMARY KEY,
    usuario      VARCHAR(50)  NOT NULL UNIQUE,
    -- bcrypt hash (cost 10)
    contrasena   VARCHAR(255) NOT NULL,
    rol          ENUM('admin','usuario') NOT NULL DEFAULT 'usuario',
    nombre       VARCHAR(100) DEFAULT NULL,
    -- TOTP (solo admin)
    totp_secret  VARCHAR(255) DEFAULT NULL,
    totp_activo  TINYINT(1)   NOT NULL DEFAULT 0,
    creado_en    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Usuarios por defecto (las contraseñas se reemplazan en el arranque del backend con bcrypt)
-- Estos valores son placeholders; el backend los sobrescribe si no existen.
INSERT INTO usuarios (usuario, contrasena, rol, nombre) VALUES
  ('admin',   '__HASH_ADMIN__',   'admin',   'Administrador'),
  ('usuario', '__HASH_USUARIO__', 'usuario', 'Usuario Lectura')
ON DUPLICATE KEY UPDATE usuario = usuario;

-- ------------------------------------------------------------
-- Tabla: medicamentos
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS medicamentos (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    nombre      VARCHAR(150) NOT NULL,
    descripcion TEXT,
    precio      DECIMAL(10,2) NOT NULL DEFAULT 0.00,
    stock       INT           NOT NULL DEFAULT 0,
    categoria   VARCHAR(80),
    creado_en   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    actualizado DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);

INSERT INTO medicamentos (nombre, descripcion, precio, stock, categoria) VALUES
('Acetaminofén 500mg x 10',   'Analgésico y antipirético de uso común',            4500.00, 200, 'Analgésicos'),
('Ibuprofeno 400mg x 10',     'Antiinflamatorio no esteroideo (AINE)',              6200.00, 150, 'Analgésicos'),
('Amoxicilina 500mg x 21',    'Antibiótico de amplio espectro (requiere fórmula)', 18500.00,  80, 'Antibióticos'),
('Loratadina 10mg x 10',      'Antihistamínico de segunda generación',              5800.00, 120, 'Antihistamínicos'),
('Omeprazol 20mg x 14',       'Inhibidor de la bomba de protones',                  9400.00,  95, 'Gastrointestinal'),
('Metformina 850mg x 30',     'Antidiabético oral (requiere fórmula)',             12300.00,  40, 'Endocrinología'),
('Vitamina C 1000mg x 30',    'Suplemento vitamínico antioxidante',                11000.00, 250, 'Vitaminas'),
('Suero Oral Sabor Fresa x1', 'Sales de rehidratación oral',                        3200.00, 180, 'Gastrointestinal');

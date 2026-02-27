<?php
declare(strict_types=1);

namespace QAWeb;

use PDO;
use RuntimeException;

/**
 * init_db.php
 * -----------
 * Inicializa una base de datos SQLite con las tablas:
 *   - propiedades (vacía)
 *   - credenciales (vacía, FK a propiedades)
 *
 * Uso:
 *   - CLI:     php init_db.php
 *   - Navegador:
 *       - Crear/asegurar:   http(s)://.../init_db.php
 *       - Reset completo:   http(s)://.../init_db.php?reset=1
 *
 * Notas:
 *   - El "reset" (drop + create) elimina el contenido actual de las tablas.
 *   - Requiere PHP 8+ y pdo_sqlite.
 */

const RUTA_DB = __DIR__ . '/data/propiedades.sqlite';

// --------- Utilidades ---------

/** Asegura carpeta de la BD y devuelve una conexión PDO. */
function pdo_sqlite(string $path): PDO
{
    $dir = \dirname($path);
    if (!\is_dir($dir)) {
        if (!\mkdir($dir, 0775, true) && !\is_dir($dir)) {
            throw new RuntimeException('No se pudo crear el directorio de la base de datos: ' . $dir);
        }
    }

    $pdo = new PDO('sqlite:' . $path, null, null, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false,
        PDO::ATTR_TIMEOUT            => 5,
    ]);
    $pdo->exec("PRAGMA foreign_keys = ON;"); // En SQLite hay que habilitarlo por conexión
    return $pdo;
}

/** Crea las tablas si no existen (idempotente). */
function asegurar_tablas(PDO $pdo): void
{
    // Tabla PROPIEDADES
    $pdo->exec(<<<SQL
CREATE TABLE IF NOT EXISTS propiedades (
    id             TEXT PRIMARY KEY,
    cf             TEXT NOT NULL,
    dom            TEXT NOT NULL,
    nom            TEXT NOT NULL,
    marca          TEXT NOT NULL,
    bck            TEXT NOT NULL,
    activo         INTEGER NOT NULL DEFAULT 1 CHECK (activo IN (0,1)),
    creado_en      TEXT NOT NULL DEFAULT (datetime('now')),
    actualizado_en TEXT NOT NULL DEFAULT (datetime('now'))
);
SQL);

    // Tabla CREDENCIALES (sin password_hash, con campos para cifrado reversible)
    $pdo->exec(<<<SQL
CREATE TABLE IF NOT EXISTS credenciales (
    id              TEXT NOT NULL,
    email           TEXT NOT NULL,
    pwd_enc         BLOB,
    pwd_nonce       BLOB,
    pwd_algo        TEXT,
    creado_en       TEXT NOT NULL DEFAULT (datetime('now')),
    actualizado_en  TEXT NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY (id, email),
    FOREIGN KEY (id) REFERENCES propiedades(id) ON DELETE CASCADE
);
SQL);

    // Índice auxiliar
    $pdo->exec("CREATE INDEX IF NOT EXISTS idx_credenciales_email ON credenciales(email);");
}

/** Elimina y recrea las tablas (drop + create). Destruye datos existentes. */
function resetear_tablas(PDO $pdo): void
{
    $pdo->beginTransaction();
    try {
        // El orden es importante por la FK de credenciales → propiedades
        $pdo->exec("DROP TABLE IF EXISTS credenciales;");
        $pdo->exec("DROP TABLE IF EXISTS propiedades;");
        $pdo->commit();
    } catch (\Throwable $t) {
        $pdo->rollBack();
        throw $t;
    }

    asegurar_tablas($pdo);
}

function responder_texto(string $texto, int $http = 200): void
{
    if (PHP_SAPI !== 'cli') {
        http_response_code($http);
        header('Content-Type: text/plain; charset=utf-8');
    }
    echo $texto;
}

// --------- Punto de entrada ---------

try {
    $pdo = pdo_sqlite(RUTA_DB);

    $reset = false;
    if (PHP_SAPI !== 'cli') {
        $reset = isset($_GET['reset']) && $_GET['reset'] === '1';
    } else {
        // CLI: permitir reset con argumento --reset (opcional)
        $args = $_SERVER['argv'] ?? [];
        $reset = \in_array('--reset', $args, true);
    }

    if ($reset) {
        resetear_tablas($pdo);
        responder_texto("✔ Reset completo: tablas 'propiedades' y 'credenciales' recreadas\nBD: " . RUTA_DB . "\n");
        exit(0);
    }

    // Modo "asegurar" (no destructivo)
    asegurar_tablas($pdo);

    responder_texto("✔ Inicialización OK: tablas disponibles y vacías\nBD: " . RUTA_DB . "\n");
} catch (\Throwable $e) {
    responder_texto("Error: " . $e->getMessage() . "\n", 500);
    exit(1);
}
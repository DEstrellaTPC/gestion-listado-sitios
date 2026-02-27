<?php
declare(strict_types=1);

namespace QAWeb;

use PDO;

/**
 * gestion_credenciales.php
 * -------------------------
 * CRUD mínimo para credenciales cifradas en la misma BD (SQLite).
 * - Crear: requiere contraseña en claro; se guarda CIFRADA (pwd_enc/pwd_nonce/pwd_algo).
 * - Editar: si dejas contraseña VACÍA, se conserva el cifrado anterior.
 * - Listar: nunca muestra contraseñas (ni hash ni cifrado).
 * - Eliminar: borra por PK compuesta (id,email).
 * - CSRF y validaciones (ID/email). Foreign key hacia propiedades(id).
 *
 * Requisitos: PHP 8+, pdo_sqlite, CRED_KEY_B64 para cifrar nuevas contraseñas.
 */

session_start();
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
require_once 'bootstrap.php';
const RUTA_DB = __DIR__ . '/data/propiedades.sqlite';

/** Conexión PDO SQLite */
function pdo_sqlite(string $path): PDO {
    $pdo = new PDO('sqlite:' . $path, null, null, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false,
        PDO::ATTR_TIMEOUT            => 5,
    ]);
    $pdo->exec("PRAGMA foreign_keys = ON;");
    return $pdo;
}

/** --- Crypto helpers (solo cifrar; aquí no desciframos porque no mostramos password) --- */
function cred_key(): string {
    $raw = getenv('CRED_KEY_B64');
    if ($raw === false || $raw === '') { $raw = $_ENV['CRED_KEY_B64'] ?? ''; }
    if ($raw === '') { throw new \RuntimeException('CRED_KEY_B64 no está configurada.'); }
    $b64 = trim($raw);
    // quitar comillas si las hubiera
    if ((str_starts_with($b64, '"') && str_ends_with($b64, '"')) || (str_starts_with($b64, "'") && str_ends_with($b64, "'"))) {
        $b64 = substr($b64, 1, -1);
        $b64 = trim($b64);
    }
    // normalizar URL-safe
    $b64 = strtr($b64, '-_', '+/');
    // padding
    $mod = strlen($b64) % 4;
    if ($mod !== 0) { $b64 .= str_repeat('=', 4 - $mod); }
    $key = base64_decode($b64, true);
    if ($key === false || strlen($key) !== 32) { throw new \RuntimeException('CRED_KEY_B64 inválida.'); }
    return $key;
}

function cifrar_password(string $plain): array {
    $key = cred_key();
    if (function_exists('sodium_crypto_secretbox')) {
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $cipher = sodium_crypto_secretbox($plain, $nonce, $key);
        return ['cipher'=>$cipher,'nonce'=>$nonce,'algo'=>'sodium_secretbox'];
    }
    if (!function_exists('openssl_encrypt')) { throw new \RuntimeException('No hay cifrado disponible.'); }
    $nonce = random_bytes(12); $tag='';
    $cipher = openssl_encrypt($plain,'aes-256-gcm',$key,OPENSSL_RAW_DATA,$nonce,$tag,'');
    if ($cipher===false) { throw new \RuntimeException('Fallo cifrando con OpenSSL.'); }
    return ['cipher'=>$cipher.$tag,'nonce'=>$nonce,'algo'=>'openssl_aes_256_gcm'];
}

/** Escapa % y _ para LIKE (con ESCAPE '\') */
function sql_like_escape(string $s): string {
    return str_replace(['%', '_'], ['\\%','\\_'], $s);
}

/** Asegura tablas mínimas */
function asegurar_tablas(PDO $pdo): void {
    // propiedades (por si ejecutan este script sin haber creado la otra tabla)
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

    // credenciales (sin password_hash)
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

    $pdo->exec("CREATE INDEX IF NOT EXISTS idx_credenciales_email ON credenciales(email);");
}

function validar_id(string $id): bool { return (bool)preg_match('/^[A-Za-z0-9_]+$/', $id); }
function validar_email(string $email): bool { return (bool)filter_var($email, FILTER_VALIDATE_EMAIL); }

function listar_propiedades_options(PDO $pdo): array {
    $stmt = $pdo->query("SELECT id, nom, activo FROM propiedades ORDER BY id ASC;");
    $out=[];
    foreach ($stmt->fetchAll() as $r) {
        $out[]=['id'=>(string)$r['id'],'nom'=>(string)$r['nom'],'activo'=>(int)$r['activo']===1];
    }
    return $out;
}

function leer_credencial(PDO $pdo, string $id, string $email): ?array {
    $st=$pdo->prepare('SELECT id,email,creado_en,actualizado_en FROM credenciales WHERE id=:id AND email=:email');
    $st->execute([':id'=>$id, ':email'=>$email]);
    $f=$st->fetch(); return $f?:null;
}

function listar_credenciales(PDO $pdo, string $q, string $idf, int $limit, int $offset): array {
    $where=[]; $params=[];
    if ($q !== '') { $where[] = "email LIKE :q ESCAPE '\\'"; $params[':q'] = '%'.sql_like_escape($q).'%'; }
    if ($idf !== '') { $where[] = 'id = :idf'; $params[':idf'] = $idf; }
    $w = $where ? ('WHERE ' . implode(' AND ', $where)) : '';
    $sql = 'SELECT id,email,creado_en,actualizado_en FROM credenciales ' . $w . ' ORDER BY id ASC, email ASC LIMIT :lim OFFSET :off';
    $st = $pdo->prepare($sql);
    foreach ($params as $k=>$v) { $st->bindValue($k, $v, PDO::PARAM_STR); }
    $st->bindValue(':lim', $limit, PDO::PARAM_INT);
    $st->bindValue(':off', $offset, PDO::PARAM_INT);
    $st->execute(); return $st->fetchAll() ?: [];
}

function contar_credenciales(PDO $pdo, string $q, string $idf): int {
    $where=[]; $params=[];
    if ($q !== '') { $where[] = "email LIKE :q ESCAPE '\\'"; $params[':q'] = '%'.sql_like_escape($q).'%'; }
    if ($idf !== '') { $where[] = 'id = :idf'; $params[':idf'] = $idf; }
    $w = $where ? ('WHERE ' . implode(' AND ', $where)) : '';
    $sql = 'SELECT COUNT(*) AS c FROM credenciales ' . $w;
    $st = $pdo->prepare($sql);
    foreach ($params as $k=>$v) { $st->bindValue($k, $v, PDO::PARAM_STR); }
    $st->execute(); $row=$st->fetch(); return (int)($row['c'] ?? 0);
}

function crear_cred(PDO $pdo, string $id, string $email, string $plain): void {
    $enc = cifrar_password($plain);
    $st=$pdo->prepare('INSERT INTO credenciales (id,email,pwd_enc,pwd_nonce,pwd_algo,creado_en,actualizado_en) VALUES (:id,:email,:enc,:nonce,:algo,datetime("now"),datetime("now"))');
    $st->execute([':id'=>$id, ':email'=>$email, ':enc'=>$enc['cipher'], ':nonce'=>$enc['nonce'], ':algo'=>$enc['algo']]);
}

function actualizar_cred(PDO $pdo, string $ido, string $emailo, string $idn, string $emailn, ?string $plain): void {
    if ($plain !== null && $plain !== '') {
        $enc = cifrar_password($plain);
        $st=$pdo->prepare('UPDATE credenciales SET id=:idn,email=:emailn,pwd_enc=:enc,pwd_nonce=:nonce,pwd_algo=:algo,actualizado_en=datetime("now") WHERE id=:ido AND email=:emailo');
        $st->execute([':idn'=>$idn, ':emailn'=>$emailn, ':enc'=>$enc['cipher'], ':nonce'=>$enc['nonce'], ':algo'=>$enc['algo'], ':ido'=>$ido, ':emailo'=>$emailo]);
    } else {
        $st=$pdo->prepare('UPDATE credenciales SET id=:idn,email=:emailn,actualizado_en=datetime("now") WHERE id=:ido AND email=:emailo');
        $st->execute([':idn'=>$idn, ':emailn'=>$emailn, ':ido'=>$ido, ':emailo'=>$emailo]);
    }
}

function eliminar_cred(PDO $pdo, string $id, string $email): void {
    $st=$pdo->prepare('DELETE FROM credenciales WHERE id=:id AND email=:email');
    $st->execute([':id'=>$id, ':email'=>$email]);
}

/* ---------- Controlador ---------- */

$pdo = pdo_sqlite(RUTA_DB);
asegurar_tablas($pdo);

$errores=[]; $mensajes=[];
$q = isset($_GET['q']) ? trim((string)$_GET['q']) : '';
$idf = isset($_GET['idf']) ? trim((string)$_GET['idf']) : '';
$per = isset($_GET['per']) ? max(5, min(100, (int)$_GET['per'])) : 15;
$page = isset($_GET['page']) ? max(1, (int)$_GET['page']) : 1;

if ($_SERVER['REQUEST_METHOD']==='POST' && isset($_POST['action'])) {
    $token = $_POST['csrf_token'] ?? '';
    if (!hash_equals($_SESSION['csrf_token'], (string)$token)) {
        $errores[]='Token CSRF inválido.';
    } else {
        $acc=(string)$_POST['action'];
        if ($acc==='crear') {
            $id=trim((string)($_POST['id']??''));
            $email=trim((string)($_POST['email']??''));
            $pass=(string)($_POST['password']??'');
            if (!validar_id($id)) $errores[]='ID inválido.';
            if (!validar_email($email)) $errores[]='Email inválido.';
            if ($pass==='') $errores[]='La contraseña es requerida para crear.';
            if (!$errores) {
                try { crear_cred($pdo,$id,$email,$pass); $mensajes[]="Credencial creada para $email / $id."; }
                catch (\Throwable $t) { $errores[]='Error al crear: '.$t->getMessage(); }
            }
        } elseif ($acc==='actualizar') {
            $ido=trim((string)($_POST['id_original']??''));
            $emailo=trim((string)($_POST['email_original']??''));
            $idn=trim((string)($_POST['id']??''));
            $emailn=trim((string)($_POST['email']??''));
            $passn=(string)($_POST['password']??'');
            if ($ido===''||$emailo==='') $errores[]='Parámetros de edición inválidos.';
            if (!validar_id($idn)) $errores[]='ID inválido.';
            if (!validar_email($emailn)) $errores[]='Email inválido.';
            if (!$errores) {
                try { actualizar_cred($pdo,$ido,$emailo,$idn,$emailn, $passn===''?null:$passn); $mensajes[]="Credencial actualizada para $emailn / $idn."; }
                catch (\Throwable $t) { $errores[]='Error al actualizar: '.$t->getMessage(); }
            }
        } elseif ($acc==='eliminar') {
            $id=trim((string)($_POST['id']??''));
            $email=trim((string)($_POST['email']??''));
            if ($id===''||$email==='') $errores[]='Parámetros de eliminación inválidos.';
            if (!$errores) {
                try { eliminar_cred($pdo,$id,$email); $mensajes[]="Credencial eliminada para $email / $id."; }
                catch (\Throwable $t) { $errores[]='Error al eliminar: '.$t->getMessage(); }
            }
        }
    }
}

$prop_ops = listar_propiedades_options($pdo);
$edit_id = isset($_GET['editar_id']) ? trim((string)$_GET['editar_id']) : '';
$edit_mail = isset($_GET['editar_email']) ? trim((string)$_GET['editar_email']) : '';
if ($edit_id!=='' && $edit_mail!=='') { $en_edicion = leer_credencial($pdo,$edit_id,$edit_mail); }

// conteo/listado
$total = contar_credenciales($pdo, $q, $idf);
$pages = max(1, (int)ceil($total / $per));
if ($page>$pages) $page=$pages;
$offset = ($page-1)*$per;

$filas = listar_credenciales($pdo, $q, $idf, $per, $offset);

function h(?string $s): string { return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); }
function u(array $o=[]): string {
    $p=$_GET;
    foreach ($o as $k=>$v){ if($v===null) unset($p[$k]); else $p[$k]=(string)$v; }
    foreach ($p as $k=>$v){ if($v===''||$v===null) unset($p[$k]); }
    $q=http_build_query($p); return $q===''?'':'?'.$q;
}
?>
<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<title>Credenciales (cifradas)</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
*{box-sizing:border-box;}
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,Ubuntu,Cantarell,Arial; margin:1.5rem}
h1{margin-bottom:.75rem}
.container{display:grid;grid-template-columns:1fr;gap:1rem}
@media(min-width:1100px){.container{grid-template-columns:350px 1fr}}
.card{border:1px solid #ddd;border-radius:12px;padding:1rem;box-shadow:0 1px 2px rgba(0,0,0,.04)}
label{display:block;margin-top:.5rem;font-weight:600}
input[type=text],input[type=email],input[type=password],select,input[type=number]{width:100%;padding:.5rem;border:1px solid #ccc;border-radius:8px}
button,.btn{padding:.5rem .9rem;border:0;border-radius:8px;background:#0a7;color:#fff;cursor:pointer;text-decoration:none;display:inline-block}
button:hover,.btn:hover{background:#096}
.btn-secondary{background:#666}.btn-secondary:hover{background:#555}
.btn-del{background:#c23}.btn-del:hover{background:#a11}
table{width:100%;border-collapse:collapse}
th,td{padding:.5rem;border-bottom:1px solid #eee;text-align:left}
.small{color:#666;font-size:.85rem}
.alert{padding:.6rem .8rem;border-radius:8px;margin-bottom:.5rem}
.alert-ok{background:#e6fff3;color:#065;border:1px solid #9ed}
.alert-err{background:#fff0f0;color:#900;border:1px solid #f7c}
.flex{display:flex;gap:.5rem;flex-wrap:wrap;align-items:center}
.controls{display:grid;grid-template-columns:1fr 1fr auto auto;gap:.5rem}
@media(max-width:900px){.controls{grid-template-columns:1fr}}
.pagination{display:flex;gap:.4rem;flex-wrap:wrap}
.pagination a,.pagination span{padding:.3rem .55rem;border-radius:8px;border:1px solid #ddd;text-decoration:none;color:#333;font-size:.9rem}
.pagination .current{background:#eef;border-color:#cde;font-weight:600}
.note{font-size:.85rem;color:#8a6100;margin-top:.25rem}
</style>
</head>
<body>
<h1>Credenciales</h1>

<div class="container">
  <div class="card">
    <h2><?= isset($en_edicion) ? 'Editar credencial' : 'Crear credencial' ?></h2>

    <?php foreach ($mensajes as $m): ?><div class="alert alert-ok"><?= h($m) ?></div><?php endforeach; ?>
    <?php foreach ($errores as $e): ?><div class="alert alert-err"><?= h($e) ?></div><?php endforeach; ?>

    <form method="post">
      <input type="hidden" name="csrf_token" value="<?= h($_SESSION['csrf_token']) ?>">
      <?php if (isset($en_edicion)): ?>
        <input type="hidden" name="id_original" value="<?= h($en_edicion['id']) ?>">
        <input type="hidden" name="email_original" value="<?= h($en_edicion['email']) ?>">
      <?php endif; ?>

      <label for="id">Propiedad (ID)</label>
      <select id="id" name="id" required>
        <option value="">— seleccionar —</option>
        <?php $currentId = $en_edicion['id'] ?? ($idf !== '' ? $idf : '');
        foreach ($prop_ops as $op): $sel = ($op['id'] === $currentId) ? 'selected' : ''; $tag = $op['activo'] ? '' : ' (inactiva)'; ?>
          <option value="<?= h($op['id']) ?>" <?= $sel ?>><?= h($op['id'].' — '.$op['nom'].$tag) ?></option>
        <?php endforeach; ?>
      </select>

      <label for="email">Email (usuario)</label>
      <input type="email" id="email" name="email" required value="<?= h($en_edicion['email'] ?? '') ?>">

      <label for="password"><?= isset($en_edicion) ? 'Nueva contraseña (opcional)' : 'Contraseña' ?></label>
      <input type="password" id="password" name="password" <?= isset($en_edicion) ? '' : 'required' ?> autocomplete="new-password">
      <?php if (isset($en_edicion)): ?>
        <div class="note">Deja vacío para conservar la contraseña cifrada actual.</div>
      <?php else: ?>
        <div class="note">La contraseña se almacenará <strong>cifrada</strong> (nunca en claro).</div>
      <?php endif; ?>

      <div class="flex" style="margin-top:.8rem;">
        <?php if (isset($en_edicion)): ?>
          <button type="submit" name="action" value="actualizar">Actualizar</button>
          <a class="btn btn-secondary" href="<?= h($_SERVER['PHP_SELF']) ?>">Cancelar</a>
        <?php else: ?>
          <button type="submit" name="action" value="crear">Crear</button>
        <?php endif; ?>
      </div>
    </form>
  </div>

  <div class="card">
    <div class="controls">
      <form method="get" class="flex" style="grid-column: 1 / -1;">
        <input type="text" name="q" placeholder="Buscar por email…" value="<?= h($q) ?>" style="flex:1; min-width: 200px;">
        <select name="idf">
          <option value="">— todas las propiedades —</option>
          <?php foreach ($prop_ops as $op): $sel = ($idf !== '' && $idf === $op['id']) ? 'selected' : ''; $tag = $op['activo'] ? '' : ' (inactiva)'; ?>
            <option value="<?= h($op['id']) ?>" <?= $sel ?>><?= h($op['id'].' — '.$op['nom'].$tag) ?></option>
          <?php endforeach; ?>
        </select>
        <label class="small" style="font-weight:600;">Por página
          <input type="number" name="per" min="5" max="100" value="<?= h((string)$per) ?>" style="width:6rem;">
        </label>
        <button class="btn" type="submit">Aplicar</button>
        <a class="btn btn-secondary" href="<?= h($_SERVER['PHP_SELF']) ?>">Reset</a>
      </form>
    </div>

    <table>
      <thead>
        <tr>
          <th style="width:12rem;">Propiedad (ID)</th>
          <th>Email</th>
          <th>Creado</th>
          <th>Actualizado</th>
          <th>Acciones</th>
        </tr>
      </thead>
      <tbody>
      <?php if (!$filas): ?>
        <tr><td colspan="5"><em>No hay credenciales.</em></td></tr>
      <?php else: foreach ($filas as $f): ?>
        <tr>
          <td><span class="small"><?= h($f['id']) ?></span></td>
          <td><?= h($f['email']) ?></td>
          <td class="small"><?= h($f['creado_en']) ?></td>
          <td class="small"><?= h($f['actualizado_en']) ?></td>
          <td class="flex">
            <a class="btn" href="<?= h(u(['editar_id'=>$f['id'],'editar_email'=>$f['email']])) ?>">Editar</a>
            <form method="post" onsubmit="return confirm('¿Eliminar credencial de <?= h($f['email']) ?> para <?= h($f['id']) ?>?');">
              <input type="hidden" name="csrf_token" value="<?= h($_SESSION['csrf_token']) ?>">
              <input type="hidden" name="id" value="<?= h($f['id']) ?>">
              <input type="hidden" name="email" value="<?= h($f['email']) ?>">
              <button class="btn btn-del" type="submit" name="action" value="eliminar">Eliminar</button>
            </form>
          </td>
        </tr>
      <?php endforeach; endif; ?>
      </tbody>
    </table>

    <div class="flex" style="justify-content:space-between; margin-top:.5rem;">
      <div class="small">
        Mostrando <strong><?= $total === 0 ? 0 : ($offset + 1) ?></strong>–<strong><?= min($offset + $per, $total) ?></strong> de <strong><?= $total ?></strong>
      </div>

      <?php if ($pages > 1): ?>
      <div class="pagination">
        <a href="<?= h(u(['page'=>1])) ?>">&laquo; Primera</a>
        <a href="<?= h(u(['page'=>max(1, $page - 1)])) ?>">&lsaquo; Anterior</a>
        <span class="current">Página <?= $page ?> / <?= $pages ?></span>
        <a href="<?= h(u(['page'=>min($pages, $page + 1)])) ?>">Siguiente &rsaquo;</a>
        <a href="<?= h(u(['page'=>$pages])) ?>">Última &raquo;</a>
      </div>
      <?php endif; ?>
    </div>
  </div>
</div>
</body>
</html>
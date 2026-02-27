<?php
declare(strict_types=1);

/**
 * Gestión CRUD de propiedades (SQLite + PDO) con:
 * - Listado con paginación.
 * - Búsqueda por texto (id, nom, marca, dom, cf, bck).
 * - Ordenamiento por columna (id, nom, marca, dom, cf, bck, activo, creado_en, actualizado_en) y dirección asc/desc.
 * - Crear/Editar/Eliminar.
 * - Campo booleano `activo` (checkbox). En la tabla, indicador verde (activo) o gris (inactivo).
 * - CSRF token, validaciones de ID/URL.
 * - Advertencias/confirmación para URL con http:// (cliente + servidor).
 *
 * Guardar en UTF-8 sin BOM.
 */

session_start();

require_once 'bootstrap.php';
const RUTA_DB = __DIR__ . '/data/propiedades.sqlite';

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

/** @return PDO */
function obtener_conexion(): PDO
{
    $pdo = new PDO('sqlite:' . RUTA_DB, options: [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false,
        PDO::ATTR_TIMEOUT            => 5,
    ]);
    $pdo->exec("PRAGMA foreign_keys = ON;");
    return $pdo;
}

/** Crea/migra esquema: agrega `activo` si faltara. */
function asegurar_esquema(PDO $pdo): void
{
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
    $cols = $pdo->query("PRAGMA table_info(propiedades);")->fetchAll();
    $nombres = array_map(fn($r) => $r['name'] ?? $r[1] ?? null, $cols);
    if (!in_array('activo', $nombres, true)) {
        $pdo->exec("ALTER TABLE propiedades ADD COLUMN activo INTEGER NOT NULL DEFAULT 1 CHECK (activo IN (0,1));");
        $pdo->exec("UPDATE propiedades SET activo = 1 WHERE activo IS NULL;");
    }
}

/** @return int */
function contar_propiedades(PDO $pdo, ?string $q = null): int
{
    if ($q !== null && $q !== '') {
        $like = '%' . str_replace(['%', '_'], ['\\%', '\\_'], $q) . '%';
        $stmt = $pdo->prepare(
            'SELECT COUNT(*) AS c FROM propiedades
             WHERE id LIKE :q ESCAPE "\\" OR nom LIKE :q ESCAPE "\\" OR marca LIKE :q ESCAPE "\\" OR dom LIKE :q ESCAPE "\\" OR cf LIKE :q ESCAPE "\\" OR bck LIKE :q ESCAPE "\\"'
        );
        $stmt->execute([':q' => $like]);
        $row = $stmt->fetch();
        return (int)($row['c'] ?? 0);
    }
    $row = $pdo->query('SELECT COUNT(*) AS c FROM propiedades;')->fetch();
    return (int)($row['c'] ?? 0);
}

/**
 * @return array<int,array<string,mixed>>
 */
function listar_propiedades(PDO $pdo, ?string $q, string $sort, string $dir, int $limit, int $offset): array
{
    $sortable = [
        'id' => 'id', 'nom' => 'nom', 'marca' => 'marca', 'dom' => 'dom', 'cf' => 'cf', 'bck' => 'bck',
        'activo' => 'activo', 'creado_en' => 'creado_en', 'actualizado_en' => 'actualizado_en'
    ];
    $orderBy = $sortable[$sort] ?? 'id';
    $direction = strtolower($dir) === 'desc' ? 'DESC' : 'ASC';

    $params = [];
    $where = '';
    if ($q !== null && $q !== '') {
        $like = '%' . str_replace(['%', '_'], ['\\%', '\\_'], $q) . '%';
        $where = 'WHERE id LIKE :q ESCAPE "\\" OR nom LIKE :q ESCAPE "\\" OR marca LIKE :q ESCAPE "\\" OR dom LIKE :q ESCAPE "\\" OR cf LIKE :q ESCAPE "\\" OR bck LIKE :q ESCAPE "\\"';
        $params[':q'] = $like;
    }

    $sql = "SELECT id, cf, dom, nom, marca, bck, activo, creado_en, actualizado_en FROM propiedades
            $where ORDER BY $orderBy $direction LIMIT :limit OFFSET :offset";
    $stmt = $pdo->prepare($sql);
    foreach ($params as $k => $v) { $stmt->bindValue($k, $v, PDO::PARAM_STR); }
    $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
    $stmt->bindValue(':offset', $offset, PDO::PARAM_INT);
    $stmt->execute();
    return $stmt->fetchAll() ?: [];
}

/** @return array<string,mixed>|null */
function leer_propiedad(PDO $pdo, string $id): ?array
{
    $stmt = $pdo->prepare('SELECT id, cf, dom, nom, marca, bck, activo FROM propiedades WHERE id = :id;');
    $stmt->execute([':id' => $id]);
    $fila = $stmt->fetch();
    return $fila ?: null;
}

/** @return bool */
function validar_url(string $url): bool
{
    $url = trim($url);
    $f = filter_var($url, FILTER_VALIDATE_URL);
    if (!$f) return false;
    $scheme = parse_url($url, PHP_URL_SCHEME);
    return in_array($scheme, ['http', 'https'], true);
}

/** @return bool */
function es_url_insegura(string $url): bool
{
    $scheme = parse_url($url, PHP_URL_SCHEME);
    return strtolower((string)$scheme) === 'http';
}

/** @return bool */
function validar_id(string $id): bool
{
    return (bool)preg_match('/^[A-Za-z0-9_]+$/', $id);
}

/**
 * @param PDO $pdo
 * @param string $id
 * @param array{cf:string,dom:string,nom:string,marca:string,bck:string,activo:int} $data
 * @param string|null $id_original Si se está editando y se cambia el ID.
 */
function guardar_propiedad(PDO $pdo, string $id, array $data, ?string $id_original = null): void
{
    if ($id_original !== null && $id_original !== $id) {
        // Cambiar la PK
        $pdo->beginTransaction();
        try {
            $stmt = $pdo->prepare('INSERT INTO propiedades
                    (id, cf, dom, nom, marca, bck, activo, creado_en, actualizado_en)
                    VALUES (:id, :cf, :dom, :nom, :marca, :bck, :activo, datetime("now"), datetime("now"));');
            $stmt->execute([
                ':id'    => $id,
                ':cf'    => $data['cf'],
                ':dom'   => $data['dom'],
                ':nom'   => $data['nom'],
                ':marca' => $data['marca'],
                ':bck'   => $data['bck'],
                ':activo'=> (int)$data['activo'],
            ]);

            $del = $pdo->prepare('DELETE FROM propiedades WHERE id = :id;');
            $del->execute([':id' => $id_original]);

            $pdo->commit();
        } catch (Throwable $t) {
            $pdo->rollBack();
            throw $t;
        }
        return;
    }

    // UPSERT
    $sql = <<<SQL
INSERT INTO propiedades (id, cf, dom, nom, marca, bck, activo, creado_en, actualizado_en)
VALUES (:id, :cf, :dom, :nom, :marca, :bck, :activo, datetime('now'), datetime('now'))
ON CONFLICT(id) DO UPDATE SET
    cf = excluded.cf,
    dom = excluded.dom,
    nom = excluded.nom,
    marca = excluded.marca,
    bck = excluded.bck,
    activo = excluded.activo,
    actualizado_en = datetime('now');
SQL;
    $stmt = $pdo->prepare($sql);
    $stmt->execute([
        ':id'    => $id,
        ':cf'    => $data['cf'],
        ':dom'   => $data['dom'],
        ':nom'   => $data['nom'],
        ':marca' => $data['marca'],
        ':bck'   => $data['bck'],
        ':activo'=> (int)$data['activo'],
    ]);
}

function eliminar_propiedad(PDO $pdo, string $id): void
{
    $stmt = $pdo->prepare('DELETE FROM propiedades WHERE id = :id;');
    $stmt->execute([':id' => $id]);
}

/**
 * Construye URLs preservando parámetros.
 * @param array<string,string|int|null> $overrides
 */
function build_url(array $overrides = []): string
{
    $params = $_GET;
    foreach ($overrides as $k => $v) {
        if ($v === null) unset($params[$k]); else $params[$k] = (string)$v;
    }
    foreach ($params as $k => $v) {
        if ($v === '' || $v === null) unset($params[$k]);
    }
    $q = http_build_query($params);
    return $q === '' ? '' : ('?' . $q);
}

$pdo = obtener_conexion();
asegurar_esquema($pdo);

$errores = [];
$mensajes = [];

// Filtros
$q    = isset($_GET['q']) ? trim((string)$_GET['q']) : '';
$sort = isset($_GET['sort']) ? (string)$_GET['sort'] : 'id';
$dir  = isset($_GET['dir']) ? (string)$_GET['dir'] : 'asc';

// Paginación
$per_page = isset($_GET['per_page']) ? max(5, min(100, (int)$_GET['per_page'])) : 15;
$page     = isset($_GET['page']) ? max(1, (int)$_GET['page']) : 1;

$total    = contar_propiedades($pdo, $q);
$pages    = max(1, (int)ceil($total / $per_page));
if ($page > $pages) { $page = $pages; }
$offset   = ($page - 1) * $per_page;

// Acciones POST
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && in_array($_POST['action'], ['crear', 'actualizar', 'eliminar'], true)) {
    // CSRF
    $token = $_POST['csrf_token'] ?? '';
    if (!hash_equals($_SESSION['csrf_token'], (string)$token)) {
        $errores[] = 'Token CSRF inválido.';
    } else {
        $accion = $_POST['action'];

        if ($accion === 'eliminar') {
            $id = trim((string)($_POST['id'] ?? ''));
            if ($id === '' || !validar_id($id)) {
                $errores[] = 'ID inválido para eliminar.';
            } else {
                try {
                    eliminar_propiedad($pdo, $id);
                    $mensajes[] = "Se eliminó la propiedad {$id}.";
                    $total = contar_propiedades($pdo, $q);
                    $pages = max(1, (int)ceil($total / $per_page));
                    if ($page > $pages) { $page = $pages; }
                } catch (Throwable $t) {
                    $errores[] = 'Error al eliminar: ' . $t->getMessage();
                }
            }
        } else {
            $id           = trim((string)($_POST['id'] ?? ''));
            $id_original  = isset($_POST['id_original']) && $_POST['id_original'] !== '' ? trim((string)$_POST['id_original']) : null;
            $cf           = trim((string)($_POST['cf'] ?? ''));
            $dom          = trim((string)($_POST['dom'] ?? ''));
            $nom          = trim((string)($_POST['nom'] ?? ''));
            $marca        = trim((string)($_POST['marca'] ?? ''));
            $bck          = trim((string)($_POST['bck'] ?? ''));
            $activo       = isset($_POST['activo']) && $_POST['activo'] === '1' ? 1 : 0;
            $confirmed_insecure = ($_POST['confirmed_insecure'] ?? '0') === '1';

            // Validaciones
            if (!validar_id($id)) { $errores[] = 'El ID debe contener solo letras, números y guion bajo (_).'; }
            if ($nom === '') { $errores[] = 'El nombre (nom) es requerido.'; }
            if ($marca === '') { $errores[] = 'La marca es requerida.'; }
            foreach (['cf' => $cf, 'dom' => $dom, 'bck' => $bck] as $k => $v) {
                if (!validar_url($v)) { $errores[] = "URL inválida en {$k}. Debe ser http(s)."; }
            }

            $inseguras = [];
            if (es_url_insegura($cf))  { $inseguras[] = 'cf'; }
            if (es_url_insegura($dom)) { $inseguras[] = 'dom'; }
            if (es_url_insegura($bck)) { $inseguras[] = 'bck'; }

            if (!$errores) {
                if ($inseguras && !$confirmed_insecure) {
                    $errores[] = 'Se detectaron URLs con http:// en: ' . implode(', ', $inseguras) . '. Confirma en el diálogo antes de guardar.';
                    $en_edicion = [ 'id' => $id, 'cf' => $cf, 'dom' => $dom, 'nom' => $nom, 'marca' => $marca, 'bck' => $bck, 'activo' => $activo ];
                } else {
                    try {
                        guardar_propiedad($pdo, $id, [
                            'cf'    => $cf,
                            'dom'   => $dom,
                            'nom'   => $nom,
                            'marca' => $marca,
                            'bck'   => $bck,
                            'activo'=> $activo,
                        ], $id_original);

                        if ($inseguras) { $mensajes[] = 'Advertencia: guardado con URL(s) inseguras (http://) en: ' . implode(', ', $inseguras) . '.'; }
                        $mensajes[] = ($accion === 'crear') ? "Se creó la propiedad {$id}." : "Se actualizó la propiedad {$id}.";
                    } catch (Throwable $t) {
                        $errores[] = 'Error al guardar: ' . $t->getMessage();
                    }
                }
            } else {
                $en_edicion = [ 'id' => $id, 'cf' => $cf, 'dom' => $dom, 'nom' => $nom, 'marca' => $marca, 'bck' => $bck, 'activo' => $activo ];
            }
        }
    }
}

$edit_id = isset($_GET['editar']) ? trim((string)$_GET['editar']) : '';
if (!isset($en_edicion) && $edit_id !== '') {
    $en_edicion = leer_propiedad($pdo, $edit_id);
}

$lista = listar_propiedades($pdo, $q, $sort, $dir, $per_page, $offset);

function h(?string $s): string { return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); }
?>
<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<title>Gestión de Propiedades</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
*{box-sizing:border-box;}
body { font-family: system-ui, -apple-system, Segoe UI, Roboto, Ubuntu, Cantarell, 'Helvetica Neue', Arial, 'Noto Sans', 'Apple Color Emoji', 'Segoe UI Emoji'; margin: 1.5rem; }
h1 { margin-bottom: .5rem; }
.container { display: grid; grid-template-columns: 1fr; gap: 1.25rem; }
@media (min-width: 1200px) { .container { grid-template-columns: 400px 1fr; } }
.card { border: 1px solid #ddd; border-radius: 12px; padding: 1rem; box-shadow: 0 1px 2px rgba(0,0,0,0.04); }
label { display: block; font-weight: 600; margin-top: .5rem; }
input[type=text], input[type=url], input[type=number] { width: 100%; padding: .5rem; border: 1px solid #ccc; border-radius: 8px; }
select { width: 100%; padding: .5rem; border: 1px solid #ccc; border-radius: 8px; }
button, .btn { padding: .5rem .9rem; border: 0; border-radius: 8px; background: #0a7; color: #fff; cursor: pointer; text-decoration: none; display: inline-block; }
button:hover, .btn:hover { background: #096; }
.btn-del { background: #c23; } .btn-del:hover { background: #a11; }
.btn-secondary { background: #666; } .btn-secondary:hover { background: #555; }
table { width: 100%; border-collapse: collapse; }
th, td { padding: .5rem; border-bottom: 1px solid #eee; text-align: left; vertical-align: top; }
.badge { display: inline-block; padding: 0 .4rem; border-radius: 999px; background: #eef; font-size: .8rem; }
.badge-warn { background: #fff4d6; color: #8a6100; }
.dot { display:inline-block; width:10px; height:10px; border-radius:50%; background:#bbb; vertical-align:middle; margin-right:.35rem; }
.dot.green { background:#16a34a; }
.dot.gray { background:#9ca3af; }
.alert { padding: .6rem .8rem; border-radius: 8px; margin-bottom: .5rem; }
.alert-ok { background: #e6fff3; color: #065; border: 1px solid #9ed; }
.alert-err { background: #fff0f0; color: #900; border: 1px solid #f7c; }
.small { color: #666; font-size: .85rem; }
.actions a { margin-right: .25rem; text-decoration: none; }
.flex { display:flex; align-items:center; gap:.5rem; flex-wrap: wrap; }
.controls { display:grid; grid-template-columns: 1fr 1fr 1fr 1fr auto; gap:.5rem; }
@media (max-width: 900px) { .controls { grid-template-columns: 1fr; } }
.pagination { display:flex; align-items:center; gap:.4rem; flex-wrap: wrap; margin-top:.5rem; }
.pagination a, .pagination span { padding: .3rem .55rem; border-radius: 8px; border: 1px solid #ddd; text-decoration:none; color:#333; font-size:.9rem; }
.pagination .current { background:#eef; border-color:#cde; font-weight:600; }
.row { display:grid; grid-template-columns: 1fr 1fr; gap: .5rem; }
@media (max-width: 700px) { .row { grid-template-columns: 1fr; } }
.note { margin-top: .25rem; font-size: .8rem; color: #8a6100; }
</style>
</head>
<body>
<h1>Gestión de Propiedades</h1>

<div class="container">
  <div class="card">
    <h2><?= isset($en_edicion) ? 'Editar propiedad' : 'Crear nueva propiedad' ?></h2>

    <?php foreach ($mensajes as $m): ?>
      <div class="alert alert-ok"><?= h($m) ?></div>
    <?php endforeach; ?>

    <?php foreach ($errores as $e): ?>
      <div class="alert alert-err"><?= h($e) ?></div>
    <?php endforeach; ?>

    <form id="formProp" method="post">
      <input type="hidden" name="csrf_token" value="<?= h($_SESSION['csrf_token']) ?>">
      <?php if (isset($en_edicion)): ?>
        <input type="hidden" name="id_original" value="<?= h($en_edicion['id']) ?>">
      <?php endif; ?>
      <input type="hidden" name="confirmed_insecure" id="confirmed_insecure" value="0">

      <label for="id">ID (clave JSON)</label>
      <input type="text" id="id" name="id" required pattern="[A-Za-z0-9_]+" value="<?= h($en_edicion['id'] ?? '') ?>">

      <label for="nom">Nombre (nom)</label>
      <input type="text" id="nom" name="nom" required value="<?= h($en_edicion['nom'] ?? '') ?>">

      <label for="marca">Marca</label>
      <input type="text" id="marca" name="marca" required value="<?= h($en_edicion['marca'] ?? '') ?>">

      <div class="row">
        <div>
          <label for="cf">CF (CloudFront o URL CDN)</label>
          <input type="url" id="cf" name="cf" required value="<?= h($en_edicion['cf'] ?? '') ?>">
          <?php if (isset($en_edicion) && $en_edicion['cf'] !== '' && str_starts_with((string)$en_edicion['cf'], 'http://')): ?>
            <div class="note">⚠ Esta URL usa <strong>http://</strong>. Considera usar <strong>https://</strong>.</div>
          <?php endif; ?>
        </div>
        <div>
          <label for="dom">Dominio (dom)</label>
          <input type="url" id="dom" name="dom" required value="<?= h($en_edicion['dom'] ?? '') ?>">
          <?php if (isset($en_edicion) && $en_edicion['dom'] !== '' && str_starts_with((string)$en_edicion['dom'], 'http://')): ?>
            <div class="note">⚠ Esta URL usa <strong>http://</strong>. Considera usar <strong>https://</strong>.</div>
          <?php endif; ?>
        </div>
      </div>

      <label for="bck">Backend (bck)</label>
      <input type="url" id="bck" name="bck" required value="<?= h($en_edicion['bck'] ?? '') ?>">
      <?php if (isset($en_edicion) && $en_edicion['bck'] !== '' && str_starts_with((string)$en_edicion['bck'], 'http://')): ?>
        <div class="note">⚠ Esta URL usa <strong>http://</strong>. Considera usar <strong>https://</strong>.</div>
      <?php endif; ?>

      <label class="flex" for="activo" style="margin-top:.6rem; align-items:center; gap:.5rem;">
        <input type="checkbox" id="activo" name="activo" value="1" <?= (isset($en_edicion) ? ((int)$en_edicion['activo'] === 1 ? 'checked' : '') : 'checked') ?>>
        <span>Propiedad <strong>activa</strong></span>
      </label>

      <div style="margin-top:.8rem" class="flex">
        <?php if (isset($en_edicion)): ?>
          <button type="submit" name="action" value="actualizar">Actualizar</button>
          <a class="btn btn-secondary" href="<?= h($_SERVER['PHP_SELF']) ?>">Cancelar edición</a>
        <?php else: ?>
          <button type="submit" name="action" value="crear">Crear</button>
        <?php endif; ?>
      </div>
    </form>
  </div>

  <div class="card">
    <div class="controls">
      <form method="get" class="flex" style="gap:.5rem; grid-column: 1 / -1;">
        <input type="text" name="q" placeholder="Buscar por id, nombre, marca o URL…" value="<?= h($q) ?>" style="flex:1; min-width: 200px;">
        <label class="small" style="font-weight:600;">Ordenar por
          <select name="sort">
            <?php
              $opts = ['id'=>'ID','nom'=>'Nombre','marca'=>'Marca','dom'=>'Dominio','cf'=>'CF','bck'=>'Backend','activo'=>'Activo','creado_en'=>'Creado','actualizado_en'=>'Actualizado'];
              foreach ($opts as $k=>$v) {
                $sel = $k === $sort ? 'selected' : '';
                echo "<option value='".h($k)."' $sel>".h($v)."</option>";
              }
            ?>
          </select>
        </label>
        <label class="small" style="font-weight:600;">Dirección
          <select name="dir">
            <option value="asc" <?= $dir==='asc'?'selected':'' ?>>Ascendente</option>
            <option value="desc" <?= $dir==='desc'?'selected':'' ?>>Descendente</option>
          </select>
        </label>
        <label class="small" style="font-weight:600;">Por página
          <input type="number" name="per_page" min="5" max="100" value="<?= h((string)$per_page) ?>" style="width:6rem;">
        </label>
        <button class="btn" type="submit">Aplicar</button>
        <a class="btn btn-secondary" href="<?= h($_SERVER['PHP_SELF']) ?>">Reset</a>
      </form>
    </div>

    <table>
      <thead>
        <tr>
          <th>ID</th>
          <th>nom</th>
          <th>marca</th>
          <th>dom</th>
          <th>cf</th>
          <th>bck</th>
          <th>Estado</th>
          <th>Acciones</th>
        </tr>
      </thead>
      <tbody>
      <?php if (!$lista): ?>
        <tr><td colspan="8"><em>No hay registros.</em></td></tr>
      <?php else: ?>
        <?php foreach ($lista as $fila): ?>
          <?php
            $warn_dom = str_starts_with((string)$fila['dom'], 'http://');
            $warn_cf  = str_starts_with((string)$fila['cf'],  'http://');
            $warn_bck = str_starts_with((string)$fila['bck'], 'http://');
            $activo   = (int)$fila['activo'] === 1;
          ?>
          <tr>
            <td><span class="badge"><?= h($fila['id']) ?></span></td>
            <td><?= h($fila['nom']) ?></td>
            <td><?= h($fila['marca']) ?></td>
            <td class="small">
                <?= h($fila['dom']) ?>
                <?php if ($warn_dom): ?><span class="badge badge-warn">http</span><?php endif; ?>
            </td>
            <td class="small">
                <?= h($fila['cf']) ?>
                <?php if ($warn_cf): ?><span class="badge badge-warn">http</span><?php endif; ?>
            </td>
            <td class="small">
                <?= h($fila['bck']) ?>
                <?php if ($warn_bck): ?><span class="badge badge-warn">http</span><?php endif; ?>
            </td>
            <td>
              <span class="dot <?= $activo ? 'green' : 'gray' ?>" title="<?= $activo ? 'Activa' : 'Inactiva' ?>"></span>
              <span class="small"><?= $activo ? 'Activa' : 'Inactiva' ?></span>
            </td>
            <td class="actions flex">
              <a class="btn" href="<?= h(build_url(['editar' => $fila['id']])) ?>">Editar</a>
              <form method="post" style="display:inline" onsubmit="return confirmarEliminacion('<?= h($fila['id']) ?>');">
                <input type="hidden" name="csrf_token" value="<?= h($_SESSION['csrf_token']) ?>">
                <input type="hidden" name="id" value="<?= h($fila['id']) ?>">
                <button class="btn btn-del" type="submit" name="action" value="eliminar">Eliminar</button>
              </form>
            </td>
          </tr>
        <?php endforeach; ?>
      <?php endif; ?>
      </tbody>
    </table>

    <div class="flex" style="justify-content:space-between; margin-top:.5rem;">
      <div class="small">
        Mostrando <strong><?= $total === 0 ? 0 : ($offset + 1) ?></strong>–<strong><?= min($offset + $per_page, $total) ?></strong> de <strong><?= $total ?></strong>
      </div>

      <?php if ($pages > 1): ?>
      <div class="pagination">
        <a href="<?= h(build_url(['page' => 1])) ?>">&laquo; Primera</a>
        <a href="<?= h(build_url(['page' => max(1, $page - 1)])) ?>">&lsaquo; Anterior</a>
        <span class="current">Página <?= $page ?> / <?= $pages ?></span>
        <a href="<?= h(build_url(['page' => min($pages, $page + 1)])) ?>">Siguiente &rsaquo;</a>
        <a href="<?= h(build_url(['page' => $pages])) ?>">Última &raquo;</a>
      </div>
      <?php endif; ?>
    </div>
  </div>
</div>

<script>
function confirmarEliminacion(id) {
  return confirm('¿Eliminar ' + id + '? Esta acción no se puede deshacer.');
}

// Confirmación antes de crear/actualizar si hay URLs con http://
(function() {
  const form = document.getElementById('formProp');
  if (!form) return;

  form.addEventListener('submit', function(ev) {
    const submitter = ev.submitter || null;
    const action = submitter && submitter.getAttribute('value') ? submitter.getAttribute('value') : '';
    if (action !== 'crear' && action !== 'actualizar') return;

    const cf  = (document.getElementById('cf')  || {}).value || '';
    const dom = (document.getElementById('dom') || {}).value || '';
    const bck = (document.getElementById('bck') || {}).value || '';
    const inseg = [];
    if (cf.startsWith('http://'))  inseg.push('cf');
    if (dom.startsWith('http://')) inseg.push('dom');
    if (bck.startsWith('http://')) inseg.push('bck');

    const hidden = document.getElementById('confirmed_insecure');
    if (!hidden) return;

    if (inseg.length > 0) {
      const msg = 'Se detectaron URL(s) con http:// en: ' + inseg.join(', ') +
                  '\n\nSe recomienda usar https:// cuando sea posible.\n\n¿Deseas continuar y guardar de todas formas?';
      if (confirm(msg)) {
        hidden.value = '1';
      } else {
        hidden.value = '0';
        ev.preventDefault();
        ev.stopPropagation();
      }
    } else {
      hidden.value = '0';
    }
  });
})();
</script>
</body>
</html>

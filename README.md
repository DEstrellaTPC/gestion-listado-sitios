# Utilidades QAWeb – SQLite + PHP (Propiedades y Credenciales)

Scripts **independientes** para inicializar y gestionar una base de datos SQLite con dos tablas relacionadas:

- **`propiedades`**: catálogo de sitios/propiedades con metadatos y estado (`activo`).
- **`credenciales`**: cuentas asociadas a cada propiedad, con **contraseñas cifradas y reversibles** para integraciones que requieren el password en texto plano (p. ej., autenticación contra Strapi).

> Estos scripts están pensados para **copiar y usar** en diferentes proyectos sin dependencias externas, usando únicamente **PHP 8+** y **PDO SQLite**.

---

## Archivos incluidos

- **`init_db.php`**
  Inicializa la base de datos (crea directorios y tablas si no existen).
  Soporta modo **reset** (drop + create) para reconstrucción limpia.

- **`gestion_propiedades.php`**
  CRUD mínimo de propiedades con:
  - Paginación
  - Campos: `id`, `nom`, `marca`, `dom`, `cf`, `bck`, `activo`
  - Advertencia de **HTTP** inseguro (http://)
  - CSRF y validaciones

- **`gestion_credenciales.php`**
  CRUD mínimo de credenciales con:
  - **Cifrado** de contraseñas nuevas (Sodium `secretbox` si está disponible, si no **OpenSSL AES-256-GCM**)
  - **Nunca** muestra contraseñas (ni hash ni cifrado)
  - Edición que **no** exige rotar password (si el campo queda vacío, se conserva)
  - Filtros + paginación y CSRF

---

## Esquema de tablas

### `propiedades`
- `id` **TEXT PK**
- `cf` **TEXT NOT NULL** — URL CDN/CloudFront
- `dom` **TEXT NOT NULL** — dominio público
- `nom` **TEXT NOT NULL** — nombre legible
- `marca` **TEXT NOT NULL**
- `bck` **TEXT NOT NULL** — backend/API base
- `activo` **INTEGER** (0/1, default 1)
- `creado_en`, `actualizado_en` **TEXT** (timestamps `datetime('now')`)

### `credenciales`
- `id` **TEXT** — FK → `propiedades.id` (ON DELETE CASCADE)
- `email` **TEXT**
- `pwd_enc` **BLOB** — ciphertext
- `pwd_nonce` **BLOB** — nonce usado para cifrar
- `pwd_algo` **TEXT** — `sodium_secretbox` o `openssl_aes_256_gcm`
- `creado_en`, `actualizado_en` **TEXT**
- **PK compuesta**: (`id`, `email`)
- Índice auxiliar: `idx_credenciales_email (email)`

> **Importante:** el diseño asume que algunos sistemas externos requieren enviar **password en texto plano**. Por eso se almacena de forma **cifrada y reversible** (no-hash). El cifrado se hace con una **llave simétrica** proporcionada por el entorno.

---

## Requisitos

- **PHP 8.0+**
- Extensión **PDO SQLite** habilitada
- Para cifrado/descifrado de contraseñas en credenciales:
  - Preferible: **libsodium** (`sodium_crypto_secretbox`)
  - Alternativa: **OpenSSL** (`openssl_*` con `aes-256-gcm`)
- Variable de entorno **`CRED_KEY_B64`** (Base64 de 32 bytes)

> Para generar una llave válida:
>
> ```bash
> php -r 'echo base64_encode(random_bytes(32)) . PHP_EOL;'
> ```

> **No** uses comillas al guardar en `.env`/entorno. Ejemplo:
>
> ```env
> CRED_KEY_B64=6QnsTm7yhjwT6vd4Z5u3P/3m5vM9m3gx3pAeRrL++Ho=
> ```

---

## Uso rápido

1. **Inicializa la base de datos**
   - CLI:
     ```bash
     php init_db.php
     ```
   - Navegador:
     ```
     http(s)://tu-sitio/init_db.php
     ```

   **Reset (reconstrucción limpia)**:
   - CLI:
     ```bash
     php init_db.php --reset
     ```
   - Navegador:
     ```
     http(s)://tu-sitio/init_db.php?reset=1
     ```

2. **Gestiona propiedades**
   - Copia `gestion_propiedades.php` a tu proyecto junto con la carpeta `data/` (o crea la ruta indicada en `RUTA_DB` dentro del archivo).
   - Abre en el navegador y crea/edita/elimina.
     Los campos con `http://` mostrarán advertencia y pedirán confirmación al guardar.

3. **Gestiona credenciales**
   - Asegúrate de tener `CRED_KEY_B64` configurada en **el proceso que ejecuta PHP** (CLI, Apache, Nginx+FPM).
   - Abre `gestion_credenciales.php`:
     - **Crear**: selecciona `id`, escribe `email` y `password` → se **cifra** al guardar.
     - **Editar**: si dejas `password` vacío, **se conserva** el cifrado actual.
     - **Eliminar**: borra por `id`+`email`.

---

## Seguridad y buenas prácticas

- **No** registres ni muestres contraseñas en claro.
- Mantén `CRED_KEY_B64` fuera del repositorio (variables de entorno, secret manager).
- Descifra **solo** al momento de **usar** la credencial (p. ej., construir payload de autenticación).
- Considera **rotación** de llave e incluir `pwd_algo`/versionado para migraciones futuras.
- Limita permisos de escritura a la carpeta `data/`.

---

## Configuración

Cada script define su propia constante:
- `RUTA_DB = __DIR__ . '/data/propiedades.sqlite'`

Si necesitas otra ruta, edítala directamente en cada archivo. Asegura que el usuario del servidor tenga **permisos de escritura** sobre la carpeta.

---

## Preguntas frecuentes (FAQ)

**1) ¿Puedo usar las credenciales en texto plano desde la BD?**
No. Se almacenan **cifradas**. Debes **descifrarlas al vuelo** con la llave (`CRED_KEY_B64`) justo antes de usarlas (por ejemplo, para un login en Strapi).

**2) ¿Qué pasa si una credencial apunta a un `id` que no existe en `propiedades`?**
La FK lo impide. Crea primero la `propiedad` o ajusta tu migración para **autocrear** placeholders (solo si aplica a tu proceso).

**3) ¿Por qué no usar hash irreversible?**
Porque algunos endpoints de terceros **exigen** el **password en claro** en el momento de autenticación. Para estos casos, se usa cifrado reversible controlado por una **llave de entorno**.

---

## Estructura sugerida del repo

```
├─gestion_propiedades.php
├─gestion_credenciales.php
├─init_db.php
└─data/
  └─ (se crea automáticamente) propiedades.sqlite
```

## Créditos

Scripts preparados para uso independiente por **QAWeb**.
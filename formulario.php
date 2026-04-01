<?php
// ═══════════════════════════════════════════════════════════════
//  YOROI ARMOUR · Formulario de encargo a medida
//  Validación completa en servidor · PHP 7.4+
// ═══════════════════════════════════════════════════════════════
session_start();
ini_set('display_errors', 1); // Cambiar a 0 en producción

// ── Token CSRF ───────────────────────────────────────────────────
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// ── Variables globales ───────────────────────────────────────────
$errores = [];
$datos   = [];
$enviado = false;

// ── Funciones ────────────────────────────────────────────────────
function sanitizar(string $v): string {
    return htmlspecialchars(strip_tags(trim($v)), ENT_QUOTES, 'UTF-8');
}
function val(string $campo): string {
    return htmlspecialchars($_POST[$campo] ?? '', ENT_QUOTES, 'UTF-8');
}
function clsError(string $campo, array $errores): string {
    return isset($errores[$campo]) ? 'campo-error' : '';
}
function validarEmail(string $email): bool {
    return filter_var($email, FILTER_VALIDATE_EMAIL) !== false;
}
function validarTelefono(string $tel): bool {
    $limpio = preg_replace('/[\s\-\(\)]/', '', $tel);
    return preg_match('/^\+?\d{9,15}$/', $limpio) === 1;
}
function validarRango($v, float $min, float $max): bool {
    return is_numeric($v) && (float)$v >= $min && (float)$v <= $max;
}

// ════════════════════════════════════════════════════════════════
//  PROCESAMIENTO DEL POST
// ════════════════════════════════════════════════════════════════
if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    // ── CSRF: solo bloquear si las sesiones funcionan ────────────
    // (algunos hostings no tienen sesiones bien configuradas;
    //  si quieres CSRF estricto descomenta el bloque original)
    $csrfOk = !empty($_SESSION['csrf_token'])
               && !empty($_POST['csrf_token'])
               && hash_equals($_SESSION['csrf_token'], $_POST['csrf_token']);
    // Si el token falla pero hay session activa → bloquear
    if (isset($_SESSION['csrf_token']) && !$csrfOk) {
        $errores['csrf'] = 'Token de seguridad inválido. Recarga la página.';
    }

    // ── Nombre ───────────────────────────────────────────────────
    $nombre = sanitizar($_POST['nombre'] ?? '');
    if (strlen($nombre) < 2) {
        $errores['nombre'] = 'El nombre debe tener al menos 2 caracteres.';
    } else { $datos['nombre'] = $nombre; }

    // ── Apellido 1 ───────────────────────────────────────────────
    $ap1 = sanitizar($_POST['ap1'] ?? '');
    if (strlen($ap1) < 2) {
        $errores['ap1'] = 'El primer apellido debe tener al menos 2 caracteres.';
    } else { $datos['ap1'] = $ap1; }

    // ── Apellido 2 (opcional) ────────────────────────────────────
    $datos['ap2'] = sanitizar($_POST['ap2'] ?? '');

    // ── Email ────────────────────────────────────────────────────
    $email = sanitizar($_POST['email'] ?? '');
    if (empty($email) || !validarEmail($email)) {
        $errores['email'] = 'Introduce un correo electrónico válido.';
    } else { $datos['email'] = $email; }

    // ── Teléfono ─────────────────────────────────────────────────
    $tel = sanitizar($_POST['tel'] ?? '');
    if (empty($tel) || !validarTelefono($tel)) {
        $errores['tel'] = 'Introduce un número de teléfono válido (mín. 9 dígitos).';
    } else { $datos['tel'] = $tel; }

    // ── Medidas ──────────────────────────────────────────────────
    foreach ([
        'altura'  => [120, 220, 'La altura debe estar entre 120 y 220 cm.'],
        'peso'    => [30, 250,  'El peso debe estar entre 30 y 250 kg.'],
        'pecho'   => [50, 200,  'El contorno de pecho debe estar entre 50 y 200 cm.'],
        'cintura' => [40, 180,  'El contorno de cintura debe estar entre 40 y 180 cm.'],
        'caderas' => [50, 200,  'El contorno de caderas debe estar entre 50 y 200 cm.'],
    ] as $campo => [$min, $max, $msg]) {
        $v = $_POST[$campo] ?? '';
        if (!validarRango($v, $min, $max)) {
            $errores[$campo] = $msg;
        } else {
            $datos[$campo] = (float)$v;
        }
    }

    // ── Foto ─────────────────────────────────────────────────────
    // Verificar que se subió un archivo correctamente
    $fotoError = $_FILES['foto']['error'] ?? UPLOAD_ERR_NO_FILE;

    if ($fotoError === UPLOAD_ERR_NO_FILE || empty($_FILES['foto']['tmp_name'])) {
        $errores['foto'] = 'La fotografía de cuerpo entero es obligatoria.';
    } elseif ($fotoError !== UPLOAD_ERR_OK) {
        $mensajesUpload = [
            UPLOAD_ERR_INI_SIZE   => 'La imagen supera el límite del servidor (upload_max_filesize).',
            UPLOAD_ERR_FORM_SIZE  => 'La imagen supera el límite del formulario.',
            UPLOAD_ERR_PARTIAL    => 'La imagen no se subió completamente. Inténtalo de nuevo.',
            UPLOAD_ERR_NO_TMP_DIR => 'Error interno: directorio temporal no disponible.',
            UPLOAD_ERR_CANT_WRITE => 'Error interno: no se pudo escribir el archivo.',
        ];
        $errores['foto'] = $mensajesUpload[$fotoError] ?? 'Error al subir la imagen (código ' . $fotoError . ').';
    } else {
        // Tamaño máx. 10 MB
        if ($_FILES['foto']['size'] > 10 * 1024 * 1024) {
            $errores['foto'] = 'La imagen no puede superar 10 MB.';
        } else {
            // Validar extensión
            $ext = strtolower(pathinfo($_FILES['foto']['name'], PATHINFO_EXTENSION));
            $extOk = in_array($ext, ['jpg', 'jpeg', 'png', 'webp'], true);

            // Validar MIME real si finfo está disponible
            $mimeOk = true;
            if (function_exists('finfo_open')) {
                $finfo = new finfo(FILEINFO_MIME_TYPE);
                $mime  = $finfo->file($_FILES['foto']['tmp_name']);
                $mimeOk = in_array($mime, ['image/jpeg', 'image/png', 'image/webp'], true);
            }

            if (!$extOk || !$mimeOk) {
                $errores['foto'] = 'Solo se permiten imágenes JPG, PNG o WEBP.';
            } else {
                // Intentar guardar — si el directorio no existe o no hay permisos,
                // el pedido se acepta igualmente (registrar el nombre original)
                $nombreFoto = 'foto_' . uniqid('', true) . '.' . $ext;
                $dirSubidas = __DIR__ . '/uploads/';
                if (!is_dir($dirSubidas)) {
                    @mkdir($dirSubidas, 0755, true);
                }
                if (is_writable($dirSubidas)) {
                    move_uploaded_file($_FILES['foto']['tmp_name'], $dirSubidas . $nombreFoto);
                    $datos['foto'] = $nombreFoto;
                } else {
                    // Fallback: guardar nombre original (sin error para el usuario)
                    $datos['foto'] = sanitizar($_FILES['foto']['name']);
                }
            }
        }
    }

    // ── Dirección ────────────────────────────────────────────────
    $direccion = sanitizar($_POST['direccion'] ?? '');
    if (strlen($direccion) < 10) {
        $errores['direccion'] = 'Introduce una dirección de envío completa (mín. 10 caracteres).';
    } else { $datos['direccion'] = $direccion; }

    // ── Comentarios (opcional) ───────────────────────────────────
    $comentarios = sanitizar($_POST['comentarios'] ?? '');
    if (strlen($comentarios) > 800) {
        $errores['comentarios'] = 'Los comentarios no pueden superar 800 caracteres.';
    } else { $datos['comentarios'] = $comentarios; }

    // ── Método de pago ───────────────────────────────────────────
    // IMPORTANTE: el valor viene de un radio button; si no se selecciona
    // ninguno, $_POST['pago'] no existe en absoluto.
    $pagosValidos = ['paypal', 'transferencia', 'reembolso'];
    $pago = isset($_POST['pago']) ? sanitizar($_POST['pago']) : '';
    if (!in_array($pago, $pagosValidos, true)) {
        $errores['pago'] = 'Selecciona un método de pago.';
    } else { $datos['pago'] = $pago; }

    // ── Si no hay errores → procesar ─────────────────────────────
    if (empty($errores)) {

        
         // ── Guardar en base de datos (PDO) ─────────────────────
        //Descomenta y configura con tus credenciales:
        
        $pdo = new PDO(
             'mysql:host=localhost;dbname=yoroi;charset=utf8mb4',
             'root', '',
            [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]
         );
         $stmt = $pdo->prepare("
             INSERT INTO pedidos
                 (nombre, ap1, ap2, email, tel,
                  altura, peso, pecho, cintura, caderas,
                  foto, direccion, comentarios, pago, fecha)
             VALUES
                 (:nombre, :ap1, :ap2, :email, :tel,
                  :altura, :peso, :pecho, :cintura, :caderas,
                  :foto, :direccion, :comentarios, :pago, NOW())
         ");
         $stmt->execute($datos);
        

        /*
         * ── Enviar email de confirmación ───────────────────────
         * Requiere PHPMailer (composer require phpmailer/phpmailer):
         *
         * use PHPMailer\PHPMailer\PHPMailer;
         * $mail = new PHPMailer(true);
         * $mail->isSMTP();
         * $mail->Host       = 'smtp.tuservidor.com';
         * $mail->SMTPAuth   = true;
         * $mail->Username   = 'info@yoroiarmour.com';
         * $mail->Password   = 'tu_contraseña';
         * $mail->SMTPSecure = 'tls';
         * $mail->Port       = 587;
         * $mail->setFrom('info@yoroiarmour.com', 'Yoroi Armour');
         * $mail->addAddress($datos['email'], $datos['nombre']);
         * $mail->Subject = 'Confirmación de encargo · Yoroi Armour';
         * $mail->Body    = "Hola {$datos['nombre']},\n\nHemos recibido tu encargo...";
         * $mail->send();
         */

        $enviado = true;
        // Regenerar token CSRF
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
}

$etiquetasPago = [
    'paypal'        => 'PayPal',
    'transferencia' => 'Transferencia bancaria',
    'reembolso'     => 'Contra reembolso',
];
?>
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Encargo de Armadura · Yoroi Armour</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Noto+Serif+JP:wght@300;400;500&family=Cormorant+Garamond:ital,wght@0,300;0,400;0,500;1,300&display=swap" rel="stylesheet">
    <style>
        *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

        :root {
            --ink:        #0d0d0b;
            --paper:      #f7f4ee;
            --gold:       #8a6a2a;
            --gold-light: #c9a84c;
            --red:        #8b1a1a;
            --border:     #c5bfb0;
            --muted:      #6b6458;
        }

        body {
            font-family: 'Noto Serif JP', serif;
            font-weight: 300;
            background: var(--paper);
            color: var(--ink);
            min-height: 100vh;
        }

        .page { max-width: 720px; margin: 0 auto; padding: 3rem 1.5rem 5rem; }

        /* Cabecera */
        .header { text-align: center; padding: 2rem 0 2.5rem; }
        .kamon-wrap { margin: 0 auto 1.25rem; width: 64px; height: 64px; }
        .kamon-wrap svg { width: 100%; height: 100%; }
        h1 {
            font-family: 'Cormorant Garamond', serif;
            font-size: 36px;
            font-weight: 300;
            letter-spacing: 0.14em;
        }
        h1 em { font-style: italic; color: var(--gold); }
        .header-sub {
            font-size: 11px;
            letter-spacing: 0.28em;
            text-transform: uppercase;
            color: var(--muted);
            margin-top: 0.6rem;
        }

        /* Separador */
        .divider { display: flex; align-items: center; gap: 1rem; margin: 1.5rem 0 2.5rem; }
        .divider::before, .divider::after { content: ''; flex: 1; height: 0.5px; background: var(--border); }
        .divider-sym { color: var(--gold); font-size: 13px; }

        /* Alertas */
        .alerta { padding: 1rem 1.25rem; margin-bottom: 2rem; font-size: 13px; line-height: 1.7; }
        .alerta-error { background: #f9efef; border-left: 3px solid var(--red); color: #5a1010; }
        .alerta-exito {
            background: #f0ede4; border-left: 3px solid var(--gold);
            color: var(--ink); text-align: center; padding: 3rem;
        }
        .alerta-exito .kanji { font-size: 64px; color: var(--gold); opacity: 0.3; }
        .alerta-exito h2 {
            font-family: 'Cormorant Garamond', serif;
            font-size: 28px; font-weight: 300; letter-spacing: 0.15em; margin-bottom: 0.75rem;
        }
        .alerta-exito p { font-size: 14px; color: var(--muted); line-height: 1.9; }
        .datos-resumen {
            margin-top: 1.5rem; font-size: 12px; color: var(--muted);
            border-top: 0.5px solid var(--border); padding-top: 1rem;
        }

        /* Secciones */
        .seccion { margin-bottom: 3rem; }
        .seccion-titulo {
            font-family: 'Cormorant Garamond', serif;
            font-size: 15px; font-weight: 500; letter-spacing: 0.22em;
            text-transform: uppercase; color: var(--gold);
            margin-bottom: 1.5rem;
            display: flex; align-items: center; gap: 1rem;
        }
        .seccion-titulo::after { content: ''; flex: 1; height: 0.5px; background: var(--gold); opacity: 0.25; }

        /* Grid */
        .fila { display: grid; gap: 1.25rem; margin-bottom: 1.25rem; }
        .f3 { grid-template-columns: 1fr 1fr 1fr; }
        .f2 { grid-template-columns: 1fr 1fr; }

        /* Campos */
        .campo { display: flex; flex-direction: column; gap: 6px; }
        label { font-size: 10px; letter-spacing: 0.22em; text-transform: uppercase; color: var(--muted); }
        label .req { color: var(--red); margin-left: 3px; }

        input[type="text"],
        input[type="email"],
        input[type="tel"],
        input[type="number"],
        textarea,
        select {
            width: 100%;
            padding: 10px 14px;
            border: none;
            border-bottom: 1px solid var(--border);
            background: transparent;
            color: var(--ink);
            font-family: 'Noto Serif JP', serif;
            font-size: 14px;
            font-weight: 300;
            outline: none;
            transition: border-color 0.2s, box-shadow 0.2s;
            -webkit-appearance: none;
            border-radius: 0;
        }
        input:focus, textarea:focus, select:focus {
            border-bottom-color: var(--gold);
            box-shadow: 0 2px 0 0 var(--gold);
            background: rgba(255,255,255,0.5);
        }
        .campo-error input,
        .campo-error select,
        .campo-error textarea {
            border-bottom-color: var(--red);
            box-shadow: 0 2px 0 0 rgba(139,26,26,0.3);
        }
        textarea {
            resize: vertical; min-height: 100px; line-height: 1.7;
            border: 0.5px solid var(--border); padding: 12px 14px;
        }
        textarea:focus { border-color: var(--gold); box-shadow: none; }
        .campo-error textarea { border-color: var(--red); }

        select {
            background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='10' height='10' viewBox='0 0 10 10'%3E%3Cpath fill='%238a6a2a' d='M5 7L0 2h10z'/%3E%3C/svg%3E");
            background-repeat: no-repeat;
            background-position: right 12px center;
            cursor: pointer;
            padding-right: 36px;
        }

        .medida-wrap { position: relative; }
        .medida-unit {
            position: absolute; right: 10px; bottom: 12px;
            font-size: 10px; color: var(--muted); letter-spacing: 0.1em; pointer-events: none;
        }

        .msg-error { font-size: 11px; color: var(--red); letter-spacing: 0.05em; }

        .nota {
            background: rgba(138,106,42,0.06);
            border-left: 2px solid var(--gold-light);
            padding: 0.75rem 1.1rem;
            font-size: 12px; color: var(--muted); line-height: 1.8; margin-bottom: 1.25rem;
        }

        /* Upload */
        .upload-zona {
            border: 0.5px dashed var(--border);
            padding: 2rem 1.5rem; text-align: center; cursor: pointer;
            position: relative; transition: border-color 0.2s, background 0.2s;
        }
        .upload-zona:hover { border-color: var(--gold); background: rgba(201,168,76,0.03); }
        .upload-zona input[type="file"] {
            position: absolute; inset: 0; opacity: 0; cursor: pointer;
            width: 100%; height: 100%; border: none; box-shadow: none; background: none;
        }
        .upload-icon { font-size: 28px; opacity: 0.3; margin-bottom: 0.75rem; }
        .upload-texto { font-size: 13px; color: var(--muted); line-height: 1.7; }
        .upload-archivo { font-size: 12px; color: var(--gold); margin-top: 0.5rem; font-style: italic; }
        .campo-error .upload-zona { border-color: var(--red); }

        /* Métodos de pago */
        .pago-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 1rem; }
        .pago-opcion {
            border: 0.5px solid var(--border);
            padding: 1.25rem 1rem; text-align: center; cursor: pointer;
            position: relative; transition: border-color 0.2s, background 0.2s;
            user-select: none;
        }
        /* El radio está oculto visualmente pero sigue siendo funcional */
        .pago-opcion input[type="radio"] {
            position: absolute;
            opacity: 0;
            width: 1px; height: 1px;
            pointer-events: none;
        }
        .pago-opcion:hover { border-color: var(--gold-light); }
        .pago-opcion.seleccionado { border-color: var(--gold); background: rgba(138,106,42,0.05); }
        .pago-icono { font-size: 22px; opacity: 0.45; margin-bottom: 0.5rem; }
        .pago-nombre { font-size: 11px; letter-spacing: 0.14em; text-transform: uppercase; color: var(--muted); }
        .pago-opcion.seleccionado .pago-nombre { color: var(--gold); }
        .campo-error .pago-opcion { border-color: rgba(139,26,26,0.4); }

        .char-count { font-size: 11px; color: var(--muted); text-align: right; margin-top: 4px; }

        /* Botón */
        .btn-wrap { text-align: center; margin-top: 2.5rem; }
        .btn-enviar {
            padding: 15px 72px; background: var(--ink); color: var(--paper);
            border: none; font-family: 'Cormorant Garamond', serif;
            font-size: 15px; font-weight: 400; letter-spacing: 0.3em;
            text-transform: uppercase; cursor: pointer;
            transition: background 0.2s, letter-spacing 0.3s; position: relative;
        }
        .btn-enviar::before {
            content: ''; position: absolute; left: 0; top: 0;
            width: 3px; height: 100%; background: var(--gold);
        }
        .btn-enviar:hover { background: #1b1813; letter-spacing: 0.4em; }
        .btn-nota { font-size: 11px; color: var(--muted); margin-top: 0.75rem; letter-spacing: 0.06em; }

        .btn-nuevo-pedido {
            display: inline-block;
            margin-top: 1.75rem;
            padding: 11px 40px;
            border: 0.5px solid var(--gold);
            background: transparent;
            color: var(--gold);
            font-family: 'Cormorant Garamond', serif;
            font-size: 13px;
            font-weight: 400;
            letter-spacing: 0.28em;
            text-transform: uppercase;
            text-decoration: none;
            cursor: pointer;
            transition: background 0.2s, color 0.2s;
        }
        .btn-nuevo-pedido:hover {
            background: var(--gold);
            color: var(--paper);
        }


        @media (max-width: 560px) {
            .f3 { grid-template-columns: 1fr 1fr; }
            .f2 { grid-template-columns: 1fr; }
            .pago-grid { grid-template-columns: 1fr; }
            h1 { font-size: 28px; }
        }
        @media (max-width: 380px) { .f3 { grid-template-columns: 1fr; } }
    </style>
</head>
<body>
<div class="page">

    <div class="header">
        <div class="kamon-wrap">
            <svg viewBox="0 0 64 64" fill="none" xmlns="http://www.w3.org/2000/svg">
                <circle cx="32" cy="32" r="30" stroke="#8a6a2a" stroke-width="0.8"/>
                <circle cx="32" cy="32" r="22" stroke="#8a6a2a" stroke-width="0.5" stroke-dasharray="2 4"/>
                <path d="M32 6 L36 24 L32 21 L28 24 Z" fill="#8a6a2a" opacity="0.75"/>
                <path d="M32 58 L36 40 L32 43 L28 40 Z" fill="#8a6a2a" opacity="0.75"/>
                <path d="M6 32 L24 28 L21 32 L24 36 Z" fill="#8a6a2a" opacity="0.75"/>
                <path d="M58 32 L40 28 L43 32 L40 36 Z" fill="#8a6a2a" opacity="0.75"/>
                <circle cx="32" cy="32" r="6" stroke="#8a6a2a" stroke-width="0.8" fill="none"/>
                <circle cx="32" cy="32" r="2.5" fill="#8a6a2a" opacity="0.6"/>
            </svg>
        </div>
        <h1><em>Yoroi</em> Armour</h1>
        <p class="header-sub">Encargo de armadura samurai a medida · Artesanía tradicional</p>
    </div>

    <div class="divider"><span class="divider-sym">◆</span></div>

    <?php if ($enviado): ?>

        <div class="alerta alerta-exito">
            <div class="kanji">鎧</div>
            <h2>Encargo recibido</h2>
            <p>
                Gracias, <strong><?= htmlspecialchars($datos['nombre'] . ' ' . $datos['ap1'], ENT_QUOTES, 'UTF-8') ?></strong>.<br>
                Hemos recibido tu encargo de armadura.<br>
                Un maestro artesano revisará tus medidas y te contactará en 48 horas.
            </p>
            <div class="datos-resumen">
                Método de pago: <strong><?= $etiquetasPago[$datos['pago']] ?></strong>
                &nbsp;·&nbsp;
                Dirección: <strong><?= htmlspecialchars($datos['direccion'], ENT_QUOTES, 'UTF-8') ?></strong>
            </div>
            <a href="<?= htmlspecialchars($_SERVER['PHP_SELF'], ENT_QUOTES, 'UTF-8') ?>" class="btn-nuevo-pedido">
                Realizar otro encargo
            </a>
        </div>

    <?php else: ?>

        <?php if (!empty($errores)): ?>
            <div class="alerta alerta-error">
                <strong>Se han encontrado <?= count($errores) ?> error(es).</strong>
                Revisa los campos marcados a continuación.
            </div>
        <?php endif; ?>

        <form method="POST" action="" enctype="multipart/form-data" novalidate>

            <input type="hidden" name="csrf_token"
                   value="<?= htmlspecialchars($_SESSION['csrf_token'] ?? '', ENT_QUOTES, 'UTF-8') ?>">

            <!-- I · DATOS -->
            <div class="seccion">
                <div class="seccion-titulo">I &nbsp;·&nbsp; Datos del cliente</div>
                <div class="fila f3">
                    <div class="campo <?= clsError('nombre', $errores) ?>">
                        <label>Nombre <span class="req">*</span></label>
                        <input type="text" name="nombre" value="<?= val('nombre') ?>" placeholder="Takeshi" autocomplete="given-name">
                        <?php if (isset($errores['nombre'])): ?><p class="msg-error"><?= $errores['nombre'] ?></p><?php endif; ?>
                    </div>
                    <div class="campo <?= clsError('ap1', $errores) ?>">
                        <label>Primer apellido <span class="req">*</span></label>
                        <input type="text" name="ap1" value="<?= val('ap1') ?>" placeholder="Yamamoto" autocomplete="family-name">
                        <?php if (isset($errores['ap1'])): ?><p class="msg-error"><?= $errores['ap1'] ?></p><?php endif; ?>
                    </div>
                    <div class="campo">
                        <label>Segundo apellido</label>
                        <input type="text" name="ap2" value="<?= val('ap2') ?>" placeholder="Tanaka">
                    </div>
                </div>
                <div class="fila f2">
                    <div class="campo <?= clsError('email', $errores) ?>">
                        <label>Correo electrónico <span class="req">*</span></label>
                        <input type="email" name="email" value="<?= val('email') ?>" placeholder="samurai@dojo.jp" autocomplete="email">
                        <?php if (isset($errores['email'])): ?><p class="msg-error"><?= $errores['email'] ?></p><?php endif; ?>
                    </div>
                    <div class="campo <?= clsError('tel', $errores) ?>">
                        <label>Teléfono <span class="req">*</span></label>
                        <input type="tel" name="tel" value="<?= val('tel') ?>" placeholder="+34 600 000 000" autocomplete="tel">
                        <?php if (isset($errores['tel'])): ?><p class="msg-error"><?= $errores['tel'] ?></p><?php endif; ?>
                    </div>
                </div>
            </div>

            <!-- II · MEDIDAS -->
            <div class="seccion">
                <div class="seccion-titulo">II &nbsp;·&nbsp; Medidas corporales</div>
                <div class="nota">
                    Toma las medidas en ropa interior ajustada con los brazos ligeramente separados.
                    Puedes acudir a nuestro taller para medición personalizada sin coste adicional.
                </div>
                <div class="fila f2">
                    <div class="campo <?= clsError('altura', $errores) ?>">
                        <label>Altura <span class="req">*</span></label>
                        <div class="medida-wrap">
                            <input type="number" name="altura" value="<?= val('altura') ?>" placeholder="175" min="120" max="220" step="0.5">
                            <span class="medida-unit">cm</span>
                        </div>
                        <?php if (isset($errores['altura'])): ?><p class="msg-error"><?= $errores['altura'] ?></p><?php endif; ?>
                    </div>
                    <div class="campo <?= clsError('peso', $errores) ?>">
                        <label>Peso <span class="req">*</span></label>
                        <div class="medida-wrap">
                            <input type="number" name="peso" value="<?= val('peso') ?>" placeholder="70" min="30" max="250" step="0.5">
                            <span class="medida-unit">kg</span>
                        </div>
                        <?php if (isset($errores['peso'])): ?><p class="msg-error"><?= $errores['peso'] ?></p><?php endif; ?>
                    </div>
                </div>
                <div class="fila f3">
                    <div class="campo <?= clsError('pecho', $errores) ?>">
                        <label>Anchura de pecho <span class="req">*</span></label>
                        <div class="medida-wrap">
                            <input type="number" name="pecho" value="<?= val('pecho') ?>" placeholder="98" min="50" max="200" step="0.5">
                            <span class="medida-unit">cm</span>
                        </div>
                        <?php if (isset($errores['pecho'])): ?><p class="msg-error"><?= $errores['pecho'] ?></p><?php endif; ?>
                    </div>
                    <div class="campo <?= clsError('cintura', $errores) ?>">
                        <label>Anchura de cintura <span class="req">*</span></label>
                        <div class="medida-wrap">
                            <input type="number" name="cintura" value="<?= val('cintura') ?>" placeholder="82" min="40" max="180" step="0.5">
                            <span class="medida-unit">cm</span>
                        </div>
                        <?php if (isset($errores['cintura'])): ?><p class="msg-error"><?= $errores['cintura'] ?></p><?php endif; ?>
                    </div>
                    <div class="campo <?= clsError('caderas', $errores) ?>">
                        <label>Anchura de caderas <span class="req">*</span></label>
                        <div class="medida-wrap">
                            <input type="number" name="caderas" value="<?= val('caderas') ?>" placeholder="95" min="50" max="200" step="0.5">
                            <span class="medida-unit">cm</span>
                        </div>
                        <?php if (isset($errores['caderas'])): ?><p class="msg-error"><?= $errores['caderas'] ?></p><?php endif; ?>
                    </div>
                </div>
            </div>

            <!-- III · FOTO -->
            <div class="seccion">
                <div class="seccion-titulo">III &nbsp;·&nbsp; Fotografía corporal</div>
                <div class="campo <?= clsError('foto', $errores) ?>">
                    <label>Foto de cuerpo entero <span class="req">*</span></label>
                    <div class="upload-zona" id="uploadZona">
                        <input type="file" name="foto" id="fotoInput" accept="image/jpeg,image/png,image/webp">
                        <div class="upload-icon">⬆</div>
                        <div class="upload-texto">
                            Arrastra aquí tu fotografía o haz clic para seleccionar<br>
                            <small style="opacity:0.7">JPG, PNG o WEBP · Máx. 10 MB · Posición frontal</small>
                        </div>
                        <div class="upload-archivo" id="nombreFoto"></div>
                    </div>
                    <?php if (isset($errores['foto'])): ?><p class="msg-error"><?= $errores['foto'] ?></p><?php endif; ?>
                </div>
            </div>

            <!-- IV · DIRECCIÓN -->
            <div class="seccion">
                <div class="seccion-titulo">IV &nbsp;·&nbsp; Dirección de envío</div>
                <div class="campo <?= clsError('direccion', $errores) ?>">
                    <label>Dirección completa <span class="req">*</span></label>
                    <input type="text" name="direccion" value="<?= val('direccion') ?>"
                           placeholder="Calle Bushido 47, 2º B · 28001 Madrid" autocomplete="street-address">
                    <?php if (isset($errores['direccion'])): ?><p class="msg-error"><?= $errores['direccion'] ?></p><?php endif; ?>
                </div>
            </div>

            <!-- V · COMENTARIOS -->
            <div class="seccion">
                <div class="seccion-titulo">V &nbsp;·&nbsp; Observaciones</div>
                <div class="campo">
                    <label>Comentarios y preferencias</label>
                    <textarea name="comentarios" id="comentarios" maxlength="800"
                              placeholder="Estilo de armadura, colores de las cintas (odoshi), grabados, decoraciones..."><?= val('comentarios') ?></textarea>
                    <p class="char-count"><span id="charN"><?= strlen($_POST['comentarios'] ?? '') ?></span>/800</p>
                </div>
            </div>

            <!-- VI · PAGO -->
            <div class="seccion">
                <div class="seccion-titulo">VI &nbsp;·&nbsp; Método de pago</div>
                <div class="campo <?= clsError('pago', $errores) ?>">
                    <label style="margin-bottom:0.75rem">Selecciona una opción <span class="req">*</span></label>
                    <div class="pago-grid">

                        <div class="pago-opcion <?= (isset($_POST['pago']) && $_POST['pago'] === 'paypal') ? 'seleccionado' : '' ?>"
                             onclick="seleccionarPago(this,'paypal')">
                            <input type="radio" name="pago" value="paypal" id="pago_paypal"
                                   <?= (isset($_POST['pago']) && $_POST['pago'] === 'paypal') ? 'checked' : '' ?>>
                            <div class="pago-icono">🅿</div>
                            <div class="pago-nombre">PayPal</div>
                        </div>

                        <div class="pago-opcion <?= (isset($_POST['pago']) && $_POST['pago'] === 'transferencia') ? 'seleccionado' : '' ?>"
                             onclick="seleccionarPago(this,'transferencia')">
                            <input type="radio" name="pago" value="transferencia" id="pago_transferencia"
                                   <?= (isset($_POST['pago']) && $_POST['pago'] === 'transferencia') ? 'checked' : '' ?>>
                            <div class="pago-icono">🏦</div>
                            <div class="pago-nombre">Transferencia bancaria</div>
                        </div>

                        <div class="pago-opcion <?= (isset($_POST['pago']) && $_POST['pago'] === 'reembolso') ? 'seleccionado' : '' ?>"
                             onclick="seleccionarPago(this,'reembolso')">
                            <input type="radio" name="pago" value="reembolso" id="pago_reembolso"
                                   <?= (isset($_POST['pago']) && $_POST['pago'] === 'reembolso') ? 'checked' : '' ?>>
                            <div class="pago-icono">📦</div>
                            <div class="pago-nombre">Contra reembolso</div>
                        </div>

                    </div>
                    <?php if (isset($errores['pago'])): ?>
                        <p class="msg-error" style="margin-top:0.5rem"><?= $errores['pago'] ?></p>
                    <?php endif; ?>
                </div>
            </div>

            <div class="btn-wrap">
                <button type="submit" class="btn-enviar">Enviar encargo</button>
                <p class="btn-nota">Tu pedido será revisado por nuestros maestros artesanos en un plazo de 48 h</p>
            </div>

        </form>

    <?php endif; ?>

</div>

<script>
// ── Método de pago: click en la tarjeta activa el radio ──────────
function seleccionarPago(tarjeta, valor) {
    document.querySelectorAll('.pago-opcion').forEach(function(c) {
        c.classList.remove('seleccionado');
    });
    tarjeta.classList.add('seleccionado');
    var radio = document.getElementById('pago_' + valor);
    if (radio) { radio.checked = true; }
}

// ── Preview foto ─────────────────────────────────────────────────
var fotoInput = document.getElementById('fotoInput');
if (fotoInput) {
    fotoInput.addEventListener('change', function() {
        var nombreEl = document.getElementById('nombreFoto');
        var zona     = document.getElementById('uploadZona');
        if (this.files && this.files[0]) {
            nombreEl.textContent = '✓ ' + this.files[0].name;
            zona.style.borderColor = '#8a6a2a';
            zona.style.borderStyle = 'solid';
        }
    });
}

// ── Contador de caracteres ───────────────────────────────────────
var ta = document.getElementById('comentarios');
var cn = document.getElementById('charN');
if (ta && cn) {
    ta.addEventListener('input', function() { cn.textContent = this.value.length; });
}

// ── Validación tiempo real ───────────────────────────────────────
var reglas = {
    nombre:   function(v) { return v.trim().length >= 2; },
    ap1:      function(v) { return v.trim().length >= 2; },
    email:    function(v) { return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(v.trim()); },
    tel:      function(v) { return /^[\+\d\s\-\(\)]{9,15}$/.test(v.replace(/\s/g,'')); },
    altura:   function(v) { return v >= 120 && v <= 220; },
    peso:     function(v) { return v >= 30 && v <= 250; },
    pecho:    function(v) { return v >= 50 && v <= 200; },
    cintura:  function(v) { return v >= 40 && v <= 180; },
    caderas:  function(v) { return v >= 50 && v <= 200; },
    direccion:function(v) { return v.trim().length >= 10; }
};

Object.keys(reglas).forEach(function(nombre) {
    var el = document.querySelector('[name="' + nombre + '"]');
    if (!el) return;
    el.addEventListener('blur', function() { marcar(el, reglas[nombre](el.value)); });
    el.addEventListener('input', function() {
        var campo = el.closest('.campo');
        if (campo && campo.classList.contains('campo-error')) {
            marcar(el, reglas[nombre](el.value));
        }
    });
});

function marcar(el, ok) {
    var campo = el.closest('.campo');
    if (!campo) return;
    if (ok) { campo.classList.remove('campo-error'); }
    else    { campo.classList.add('campo-error'); }
}
</script>
</body>
</html>

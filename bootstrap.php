<?php
ini_set('pcre.jit', '0');
date_default_timezone_set('America/Merida');
// Carga de variables de entorno
$envPath = __DIR__ . '/.env';
if (is_readable($envPath)) :
	foreach (file($envPath, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) :
		$line = trim($line);
		if ($line === '' || str_starts_with($line, '#') || !str_contains($line, '=')) :
			continue;
		endif;
		[$k, $v] = explode('=', $line, 2);
		$k = trim($k);
		$v = trim($v);
		if ($k !== '' && getenv($k) === false) :
			putenv("$k=$v");
			$_ENV[$k] = $v;
			$_SERVER[$k] = $v;
		endif;
	endforeach;
endif;
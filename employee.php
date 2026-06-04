<?php
declare(strict_types=1);

define('EMPLOYEE_ENTRY', true);
if (empty($_GET['view'])) {
    $_GET['view'] = 'apply';
}

require __DIR__ . '/index.php';

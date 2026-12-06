<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/Helpers/ui.php';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    sg_handle_post_csrf();
    sg_container()->auth->logout();
}
sg_redirect('login.php');

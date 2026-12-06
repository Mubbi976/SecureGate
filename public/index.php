<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/Helpers/ui.php';

$c = sg_container();
if ($c->session->isAuthenticated()) {
    sg_redirect('dashboard.php');
}
if ($c->session->isMfaPending()) {
    sg_redirect('mfa_verify.php');
}
sg_redirect('login.php');

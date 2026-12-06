<?php
declare(strict_types=1);

/**
 * Root entry point redirecting cleanly to the public web root.
 */
header('Location: public/index.php', true, 302);
exit;

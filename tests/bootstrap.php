<?php

declare(strict_types=1);

$candidates = [
    __DIR__.'/../vendor/autoload.php',
    __DIR__.'/../../../../vendor/autoload.php',
];

foreach ($candidates as $autoload) {
    if (is_file($autoload)) {
        require_once $autoload;

        return;
    }
}

throw new RuntimeException('Unable to locate Composer autoload.php for nvl/auth-identity-bridge tests.');

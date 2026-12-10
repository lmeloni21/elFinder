<?php

// Called by the distributed connector templates after web-server authentication.
function elFinderPrivateOptions(): array
{
    $user = $_SERVER['REMOTE_USER'] ?? '';
    if (!is_string($user) || $user === '') {
        http_response_code(401);
        exit;
    }

    $configured = getenv('ELFINDER_PRIVATE_STORAGE');
    $documentRoot = $_SERVER['DOCUMENT_ROOT'] ?? '';
    $base = $configured ? realpath($configured) : false;
    $web = $documentRoot !== '' ? realpath($documentRoot) : false;
    if (!$base || !$web || !class_exists('finfo') || !is_dir($base) || !is_writable($base)
        || (DIRECTORY_SEPARATOR === '/' && (fileperms($base) & 0077) !== 0)
        || $base === $web || str_starts_with($base, rtrim($web, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR)
        || str_starts_with($web, rtrim($base, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR)) {
        http_response_code(503);
        exit;
    }

    $userKey = hash('sha256', $user);
    $home = $base . DIRECTORY_SEPARATOR . $userKey;
    $files = $home . DIRECTORY_SEPARATOR . 'files';
    $trash = $home . DIRECTORY_SEPARATOR . 'trash';
    $tmp = $home . DIRECTORY_SEPARATOR . 'tmp';
    foreach ([$home, $files, $trash, $tmp] as $path) {
        if ((!is_dir($path) && !@mkdir($path, 0700) && !is_dir($path))
            || is_link($path) || !is_writable($path) || realpath($path) !== $path
            || (DIRECTORY_SEPARATOR === '/' && (fileperms($path) & 0077) !== 0)) {
            http_response_code(503);
            exit;
        }
    }

    $volume = [
        'URL' => '', 'tmbURL' => '', 'tmbPath' => '', 'substituteImg' => false,
        'tmpPath' => $tmp, 'quarantine' => $tmp, 'followSymLinks' => false,
        'dirMode' => 0700, 'fileMode' => 0600, 'uploadMaxSize' => '16M',
        'cacheHeaders' => ['Cache-Control: private, no-store', 'Expires:', 'Pragma:'],
        'onetimeUrl' => false, 'uploadDeny' => ['all'],
        'uploadAllow' => ['text/plain', 'image/jpeg', 'image/png', 'image/gif', 'image/x-icon', 'image/x-ms-bmp'],
        'uploadOrder' => ['deny', 'allow'],
        'attributes' => [['pattern' => '~(?:^|/)\.[^/]+(?:/|$)~', 'read' => false,
            'write' => false, 'locked' => true, 'hidden' => true]],
        'disabled' => ['archive', 'extract', 'zipdl', 'url', 'chmod'],
    ];
    return [
        'sessionCacheKey' => 'elfinder_' . $userKey, 'netVolumesSessionKey' => 'elfinder_net_' . $userKey,
        'commonTempPath' => $tmp, 'connectionFlagsPath' => $tmp,
        'disabledCommands' => ['callback', 'netmount', 'editor'],
        'urlUploadFilter' => static fn () => false,
        'roots' => [
            ['driver' => 'LocalFileSystem', 'path' => $files, 'trashHash' => 't1_Lw'] + $volume,
            ['driver' => 'Trash', 'id' => '1', 'path' => $trash] + $volume,
        ],
    ];
}

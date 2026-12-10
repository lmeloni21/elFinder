<?php
require __DIR__ . '/bootstrap.php';
require dirname(__DIR__, 2) . '/php/connector.private.php';

$fixture = sys_get_temp_dir() . '/elfinder-profile-' . bin2hex(random_bytes(6));
mkdir($fixture, 0700);
mkdir("$fixture/www", 0700);
mkdir("$fixture/storage", 0700);
register_shutdown_function('securityRemoveFixture', $fixture);
putenv("ELFINDER_PRIVATE_STORAGE=$fixture/storage");
$_SERVER['DOCUMENT_ROOT'] = "$fixture/www";
$_SERVER['REQUEST_METHOD'] = 'POST';

$tests['private template separates users, sessions, temporary data and trash'] = function () {
    $_SERVER['REMOTE_USER'] = 'alpha';
    $a = elFinderPrivateOptions();
    $_SERVER['REMOTE_USER'] = 'beta';
    $b = elFinderPrivateOptions();
    securityAssert($a['roots'][0]['path'] !== $b['roots'][0]['path'] && $a['commonTempPath'] !== $b['commonTempPath']
        && $a['sessionCacheKey'] !== $b['sessionCacheKey'], 'Identity boundary missing');
    $b['session'] = new SecurityTestSession();
    $finder = new elFinder($b);
    securityAssert($finder->loaded() && !$finder->commandExists('netmount') && !$finder->commandExists('editor'), 'Unexpected connector commands');
    $trash = $finder->getVolume('t1_Lw');
    securityAssert($trash && $trash->commandDisabled('upload') && $trash->commandDisabled('zipdl'), 'Unexpected trash commands');
};
$tests['private profile prevents caching authenticated downloads'] = function () {
    $_SERVER['REMOTE_USER'] = 'alpha';
    $options = elFinderPrivateOptions();
    $options['session'] = new SecurityTestSession();
    $options['roots'][0]['id'] = 'private';
    file_put_contents($options['roots'][0]['path'] . '/document.txt', 'private document');
    $finder = new elFinder($options);
    $volume = $finder->getVolume('lprivate_Lw');
    $result = $finder->exec('file', ['target' => securityHash($volume, 'document.txt'), 'download' => '1', 'cpath' => '']);
    securityAssert(!empty($result['pointer']), 'Authorized download must succeed');
    fclose($result['pointer']);
    securityAssert(in_array('Cache-Control: private, no-store', $result['header'], true), 'Private download can be cached');
};
class SecurityObjectAncestry extends elFinderVolumeBox
{
    public function resolve($path) {
        $this->root = '/folder';
        return $this->checkedObjectPath($path, static fn ($item) => ['sub' => ['folder'], 'record' => ['sub']][$item] ?? []);
    }
}
$tests['remote object paths require parent metadata for each subfolder'] = function () {
    $volume = new SecurityObjectAncestry();
    securityAssert($volume->resolve('/folder/sub/record') === '/folder/sub/record', 'Verified descendant missing');
    securityAssert($volume->resolve('/folder/record') === false, 'Unverified parent accepted');
};
$tests['chunk reservation counts separate unfinished files in one temporary directory'] = function () use ($fixture) {
    $tmp = "$fixture/staging";
    mkdir($tmp, 0700);
    $options = elFinderPrivateOptions();
    $options['session'] = new SecurityTestSession();
    $options['chunkTempMaxBytes'] = 2048;
    $finder = new elFinder($options);
    $volume = $finder->getVolume('t1_Lw');
    $piece = "$fixture/piece";
    file_put_contents($piece, 'A');
    $_POST['range'] = '0,1,1536';
    $store = new ReflectionMethod(elFinder::class, 'checkChunkedFile');
    securityAssert($store->invoke($finder, $piece, 'first.txt.0_1.part', 1, $tmp, $volume) === ['', ''], 'First reservation failed');
    $result = $store->invoke($finder, $piece, 'second.txt.0_1.part', 2, $tmp, $volume);
    securityAssert($result === [elFinder::ERROR_UPLOAD_FILE_SIZE, false], 'Aggregate quota was not enforced');
    unset($_POST['range']);
};
exit(securityRunTests($tests));

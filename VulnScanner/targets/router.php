<?php
/**
 * VulnScanner 靶场路由脚本 — 供 docker-compose.prod.yml 中的 PHP 内置服务器使用
 *
 * 启动方式（见 docker-compose.prod.yml）:
 *   php -S 0.0.0.0:8080 /var/www/html/router.php
 *
 * PHP 内置服务器在指定 router script 后，会对「每个」请求先调用本脚本；
 * 返回 false 才会落到内置服务器的默认静态文件处理逻辑。
 *
 * 靶场目录结构（9 个独立靶场，各自带 index.php）:
 *   /targets/sqli/index.php, /targets/xss/index.php, ... /targets/idor/index.php
 * 因此 /targets/sqli/ 这类「目录 + 末尾斜杠」请求需要本脚本补上 index.php，
 * 否则内置服务器无法提供目录索引而返回 404。
 *
 * 注意：本文件不改变任何靶场逻辑，仅做路径解析，保持靶场的漏洞行为不变。
 */

$uri  = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$uri  = urldecode($uri);
$root = __DIR__;                                   // /var/www/html
$path = realpath($root . $uri);

// 归一化目录请求：/targets/sqli/ → /targets/sqli/index.php
if ($path !== false && is_dir($path)) {
    $index = rtrim($path, '/\\') . DIRECTORY_SEPARATOR . 'index.php';
    if (is_file($index)) {
        $path = realpath($index);
        $uri  = rtrim($uri, '/') . '/index.php';
    }
}

// 路径穿越防护：解析后的真实路径必须仍在靶场根目录内
$inRoot = ($path !== false)
    && (strpos($path, realpath($root) . DIRECTORY_SEPARATOR) === 0);

if (!$inRoot) {
    // 交给内置服务器处理（静态资源、phpinfo 等），由其决定 404
    if ($path !== false && is_file($path)) {
        return false;
    }
    // 带子路径的靶场端点（如 /idor/api/users/1）：交给首段目录的 index.php 自行路由
    $segments = explode('/', trim($uri, '/'));
    if (count($segments) >= 2) {
        $dirIndex = realpath(
            $root . DIRECTORY_SEPARATOR . $segments[0] . DIRECTORY_SEPARATOR . 'index.php'
        );
        if ($dirIndex !== false && is_file($dirIndex)) {
            chdir(dirname($dirIndex));
            require $dirIndex;
            return true;
        }
    }
    http_response_code(404);
    header('Content-Type: text/plain; charset=utf-8');
    echo "404 Not Found: {$uri}\n";
    return true;
}

// 静态资源（非 PHP）交回内置服务器，保留正确的 MIME 与 Range 处理
if (is_file($path) && strtolower(pathinfo($path, PATHINFO_EXTENSION)) !== 'php') {
    return false;
}

// PHP 脚本：切换工作目录后再执行，保证靶场内的相对路径（如 uploads/、comments.json）正常
if (is_file($path)) {
    chdir(dirname($path));
    require $path;
    return true;
}

http_response_code(404);
header('Content-Type: text/plain; charset=utf-8');
echo "404 Not Found: {$uri}\n";
return true;

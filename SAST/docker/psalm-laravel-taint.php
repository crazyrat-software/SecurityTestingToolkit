<?php
// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
// Taint knowledge for Laravel, which Psalm does not have of its own.
//
// Psalm's built-in sources are PHP's superglobals and its built-in sinks are PHP's
// own functions. A Laravel app reads input through $request->input() and queries
// through DB::select() or ->whereRaw(), which Psalm knows nothing about, so on
// Laravel code it finds nothing. psalm-plugin-laravel teaches it, but cannot be used
// here (it boots the application). This plugin marks the same methods directly: it
// runs as each class is read from the project's vendor/ and sets, on the methods
// listed below, "returns user input" (a source) or "this argument reaches SQL, a
// shell, a URL, a file..." (a sink). It changes nothing else.
//
// Used only when SK_PSALM_INSTALL=1 put the framework's classes where Psalm can
// read them; with no Laravel in the tree no class below is ever visited.
//
// Coverage is the common routes in, and the sinks Laravel code actually uses; it
// is not every API. Absence of a finding is not absence of a flaw.

use Psalm\Plugin\EventHandler\AfterClassLikeVisitInterface;
use Psalm\Plugin\EventHandler\Event\AfterClassLikeVisitEvent;
use Psalm\Type\TaintKind;

final class SastkitLaravelTaint implements AfterClassLikeVisitInterface
{
    /** class => methods whose return value is user input */
    private const SOURCES = [
        'Illuminate\Http\Request' => ['input', 'query', 'post', 'all', 'only', 'except', 'json', 'header',
            'cookie', 'string', 'str', 'route', 'bearertoken', '__get', 'getcontent', 'get', 'getpathinfo',
            'getrequesturi', 'getquerystring', 'getuser'],
        'Illuminate\Http\Concerns\InteractsWithInput' => ['input', 'query', 'post', 'all', 'only', 'except',
            'header', 'cookie', 'string', 'str', 'bearertoken'],
        'Illuminate\Foundation\Http\FormRequest' => ['validated', 'safe'],
        'Illuminate\Http\Concerns\InteractsWithContentTypes' => [],
        'Symfony\Component\HttpFoundation\InputBag' => ['get', 'all'],
        'Symfony\Component\HttpFoundation\ParameterBag' => ['get', 'all'],
        'Symfony\Component\HttpFoundation\HeaderBag' => ['get', 'all'],
        'Symfony\Component\HttpFoundation\Request' => ['get', 'getcontent', 'getpathinfo', 'getrequesturi'],
    ];

    /** class => [method => [argument offsets]] and the kind of sink it is */
    private const SINKS = [
        TaintKind::INPUT_SQL => [
            'Illuminate\Database\Query\Builder' => ['whereraw' => [0], 'orwhereraw' => [0], 'selectraw' => [0],
                'orderbyraw' => [0], 'groupbyraw' => [0], 'havingraw' => [0], 'orhavingraw' => [0],
                'fromraw' => [0], 'raw' => [0]],
            'Illuminate\Database\Eloquent\Builder' => ['whereraw' => [0], 'orwhereraw' => [0],
                'selectraw' => [0], 'orderbyraw' => [0], 'groupbyraw' => [0], 'havingraw' => [0]],
            'Illuminate\Database\Connection' => ['select' => [0], 'selectone' => [0], 'scalar' => [0],
                'statement' => [0], 'affectingstatement' => [0], 'unprepared' => [0], 'cursor' => [0],
                'selectfromwriteconnection' => [0], 'raw' => [0]],
            'Illuminate\Support\Facades\DB' => ['select' => [0], 'selectone' => [0], 'scalar' => [0],
                'statement' => [0], 'affectingstatement' => [0], 'unprepared' => [0], 'cursor' => [0],
                'raw' => [0], 'insert' => [0], 'update' => [0], 'delete' => [0]],
            'Illuminate\Database\Query\Expression' => ['__construct' => [0]],
        ],
        TaintKind::INPUT_HTML => [
            'Illuminate\Support\HtmlString' => ['__construct' => [0]],
            'Illuminate\Support\Facades\Blade' => ['render' => [0]],
        ],
        TaintKind::INPUT_SHELL => [
            'Symfony\Component\Process\Process' => ['__construct' => [0], 'fromshellcommandline' => [0]],
            'Illuminate\Process\PendingProcess' => ['run' => [0]],
            'Illuminate\Support\Facades\Process' => ['run' => [0], 'start' => [0]],
        ],
        TaintKind::INPUT_SSRF => [
            'Illuminate\Http\Client\PendingRequest' => ['get' => [0], 'post' => [0], 'put' => [0],
                'patch' => [0], 'delete' => [0], 'head' => [0], 'send' => [1]],
            'Illuminate\Support\Facades\Http' => ['get' => [0], 'post' => [0], 'put' => [0], 'patch' => [0],
                'delete' => [0], 'head' => [0], 'send' => [1]],
            'GuzzleHttp\Client' => ['request' => [1], 'get' => [0], 'post' => [0], 'put' => [0],
                'patch' => [0], 'delete' => [0], 'head' => [0], 'requestasync' => [1], 'getasync' => [0],
                'postasync' => [0]],
        ],
        TaintKind::INPUT_FILE => [
            'Illuminate\Routing\ResponseFactory' => ['download' => [0], 'file' => [0]],
            'Illuminate\Support\Facades\Response' => ['download' => [0], 'file' => [0]],
            'Symfony\Component\HttpFoundation\BinaryFileResponse' => ['__construct' => [0]],
            'Illuminate\Filesystem\Filesystem' => ['get' => [0], 'put' => [0], 'delete' => [0],
                'move' => [0, 1], 'copy' => [0, 1], 'append' => [0], 'requirefile' => [0]],
            'Illuminate\Support\Facades\File' => ['get' => [0], 'put' => [0], 'delete' => [0],
                'move' => [0, 1], 'copy' => [0, 1], 'append' => [0]],
        ],
        TaintKind::INPUT_HEADER => [
            'Illuminate\Routing\Redirector' => ['away' => [0], 'to' => [0]],
            'Illuminate\Support\Facades\Redirect' => ['away' => [0], 'to' => [0]],
        ],
    ];

    public static function afterClassLikeVisit(AfterClassLikeVisitEvent $event): void
    {
        $storage = $event->getStorage();
        $class = $storage->name;

        foreach (self::SOURCES[$class] ?? [] as $name) {
            foreach (self::tables($storage) as $table) {
                if (isset($table[$name])) {
                    $table[$name]->taint_source_types |= TaintKind::ALL_INPUT;
                }
            }
        }
        foreach (self::SINKS as $kind => $classes) {
            foreach ($classes[$class] ?? [] as $name => $offsets) {
                foreach (self::tables($storage) as $table) {
                    if (!isset($table[$name])) {
                        continue;
                    }
                    foreach ($offsets as $i) {
                        if (isset($table[$name]->params[$i])) {
                            $table[$name]->params[$i]->sinks |= $kind;
                        }
                    }
                }
            }
        }
    }

    /** the method tables of a class: real methods, and the @method ones a facade declares */
    private static function tables($storage): array
    {
        $tables = [];
        foreach (['methods', 'pseudo_methods', 'pseudo_static_methods'] as $p) {
            if (property_exists($storage, $p) && is_array($storage->$p)) {
                $tables[] = &$storage->$p;
            }
        }
        return $tables;
    }
}

@echo off
title SecureChat Crypto Test Server
echo Starting local server on http://127.0.0.1:8765/tests/run_tests.html ...
echo Press Ctrl+C in this window to stop the server when done.
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$root = (Resolve-Path '%~dp0..').Path; " ^
  "$port = 8765; " ^
  "$listener = New-Object System.Net.HttpListener; " ^
  "$listener.Prefixes.Add('http://127.0.0.1:' + $port + '/'); " ^
  "$listener.Start(); " ^
  "Start-Process ('http://127.0.0.1:' + $port + '/tests/run_tests.html'); " ^
  "$mime = @{ '.html'='text/html'; '.js'='application/javascript'; '.mjs'='application/javascript'; '.css'='text/css'; '.json'='application/json' }; " ^
  "while ($listener.IsListening) { " ^
  "  $ctx = $listener.GetContext(); " ^
  "  $rel = $ctx.Request.Url.AbsolutePath.TrimStart('/').Replace('/','\'); " ^
  "  $full = Join-Path $root $rel; " ^
  "  if (Test-Path $full -PathType Leaf) { " ^
  "    $ext = [System.IO.Path]::GetExtension($full).ToLower(); " ^
  "    $ctx.Response.ContentType = if ($mime.ContainsKey($ext)) { $mime[$ext] } else { 'application/octet-stream' }; " ^
  "    $bytes = [System.IO.File]::ReadAllBytes($full); " ^
  "    $ctx.Response.ContentLength64 = $bytes.Length; " ^
  "    $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length); " ^
  "  } else { $ctx.Response.StatusCode = 404; } " ^
  "  $ctx.Response.Close(); " ^
  "}"

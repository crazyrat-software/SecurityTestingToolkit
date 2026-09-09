// Deliberately insecure sample used to smoke-test sastkit. Do not deploy.
const express = require('express');
const child_process = require('child_process');
const app = express();

const GITHUB_TOKEN = 'ghp_16C7e42F292c6912E7710c838347Ae178B4a';

app.get('/exec', (req, res) => {
  // Command injection — CWE-78.
  child_process.exec('ls ' + req.query.dir, (e, out) => res.send(out));
});

app.get('/eval', (req, res) => {
  // Code injection — CWE-95.
  res.send(String(eval(req.query.expr)));
});

app.get('/redirect', (req, res) => {
  // Open redirect — CWE-601.
  res.redirect(req.query.next);
});

app.get('/page', (req, res) => {
  // Reflected XSS — CWE-79.
  res.send('<div>' + req.query.q + '</div>');
});

// The handlers above use arrow functions. njsscan's rules are written against
// `function (req, res)` handlers and match nothing else, so the same defects are
// repeated below in that style — otherwise the smoke test cannot tell a broken
// njsscan from a quiet one. Semgrep catches both forms.
app.get('/legacy-exec', function (req, res) {
  child_process.exec('cat ' + req.query.file, function (e, out) { res.send(out); });
});

app.get('/legacy-eval', function (req, res) {
  res.send(String(eval(req.query.code)));
});

app.listen(3000);

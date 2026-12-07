// Exemplos para as regras de fluxo de dado (taint) do semgrep.
// "ruleid: X" = a linha seguinte TEM que ser apontada pela regra X.
// "ok: X"     = a linha seguinte NÃO pode ser apontada pela regra X.
const express = require("express");
const fs = require("fs");
const path = require("path");
const child_process = require("child_process");
const axios = require("axios");
const { Pool } = require("pg");

const app = express();
const db = new Pool();

app.get("/busca", async (req, res) => {
  const nome = req.query.nome;
  const sql = `SELECT * FROM users WHERE nome = '${nome}'`;
  // ruleid: sg-taint-js-sqli
  const r = await db.query(sql);
  // ok: sg-taint-js-sqli
  const r2 = await db.query("SELECT * FROM users WHERE nome = $1", [nome]);
  res.json({ r, r2 });
});

app.post("/ping", (req, res) => {
  const host = req.body.host;
  // ruleid: sg-taint-js-cmdi
  child_process.exec("ping -c 1 " + host);
  // ok: sg-taint-js-cmdi
  child_process.execFile("ping", ["-c", "1", host]);
  res.json({});
});

app.get("/arquivo", (req, res) => {
  const nome = req.query.nome;
  // ruleid: sg-taint-js-path
  fs.readFile(path.join(__dirname, "uploads", nome), (e, d) => res.json({ d }));
});

app.get("/arquivo2", (req, res) => {
  const nome = path.basename(req.query.nome);
  // ok: sg-taint-js-path
  fs.readFile(path.join(__dirname, "uploads", nome), (e, d) => res.json({ d }));
});

app.get("/proxy", async (req, res) => {
  // ruleid: sg-taint-js-ssrf
  const r = await axios.get(req.query.url);
  res.json(r.data);
});

app.get("/sair", (req, res) => {
  // ruleid: sg-taint-js-redirect
  res.redirect(req.query.next);
});

app.get("/calc", (req, res) => {
  const expr = req.query.expr;
  // ruleid: sg-taint-js-eval
  res.json({ v: eval(expr) });
});

app.get("/ola", (req, res) => {
  // ruleid: sg-taint-js-xss
  res.send("<h1>Olá " + req.query.nome + "</h1>");
});

app.get("/ola2", (req, res) => {
  // ok: sg-taint-js-xss
  res.json({ nome: req.query.nome });
});

app.post("/login", async (req, res) => {
  // ruleid: sg-taint-js-nosqli
  const u = await User.findOne({ email: req.body.email, senha: req.body.senha });
  // ok: sg-taint-js-nosqli
  const u2 = await User.findOne({ email: String(req.body.email) });
  res.json({ u, u2 });
});

app.get("/fotos", async (req, res) => {
  const termo = req.query.q;
  // ruleid: sg-taint-js-postgrest
  const { data } = await supabase.from("fotos").select("*").or(`titulo.ilike.%${termo}%,dono.eq.${termo}`);
  // ok: sg-taint-js-postgrest
  const { data: d2 } = await supabase.from("fotos").select("*").eq("titulo", termo);
  res.json({ data, d2 });
});

function semRequisicao(nome) {
  // ok: sg-taint-js-sqli
  return db.query("SELECT * FROM t WHERE n = '" + nome + "'");
}

# Exemplos para as regras de fluxo de dado (taint) do semgrep.
# "ruleid: X" = a linha seguinte TEM que ser apontada pela regra X.
# "ok: X"     = a linha seguinte NÃO pode ser apontada pela regra X.
import io
import os
import pickle
import sqlite3
import subprocess

import openpyxl
import requests
import yaml
from flask import Flask, redirect, render_template_string, request, send_file, url_for
from werkzeug.utils import secure_filename

app = Flask(__name__)
db = sqlite3.connect("x.db")


@app.route("/busca")
def busca():
    nome = request.args.get("nome", "")
    consulta = "SELECT * FROM users WHERE nome = '" + nome + "'"
    cur = db.cursor()
    # ruleid: sg-taint-py-sqli
    cur.execute(consulta)
    # ok: sg-taint-py-sqli
    cur.execute("SELECT * FROM users WHERE nome = ?", (nome,))
    pagina = int(request.args.get("pagina", "1"))
    # ok: sg-taint-py-sqli
    cur.execute(f"SELECT * FROM users LIMIT 10 OFFSET {pagina * 10}")
    return "ok"


@app.route("/ping")
def ping():
    host = request.form["host"]
    # ruleid: sg-taint-py-cmdi
    subprocess.run(f"ping -c 1 {host}", shell=True)
    # ok: sg-taint-py-cmdi
    subprocess.run(["ping", "-c", "1", host])
    # ruleid: sg-taint-py-cmdi
    os.system("nslookup " + host)
    return "ok"


@app.route("/ola")
def ola():
    texto = "<h1>Olá " + request.args.get("nome", "") + "</h1>"
    # ruleid: sg-taint-py-ssti
    return render_template_string(texto)


@app.route("/arquivo/<nome>")
def arquivo(nome):
    caminho = os.path.join("uploads", nome)
    # ruleid: sg-taint-py-path
    return send_file(caminho)


@app.route("/arquivo2")
def arquivo2():
    nome = secure_filename(request.args["nome"])
    # ok: sg-taint-py-path
    with open(os.path.join("uploads", nome)) as f:
        return f.read()


@app.route("/planilha", methods=["POST"])
def planilha():
    dados = request.files["f"].read()
    # ok: sg-taint-py-path
    return send_file(io.BytesIO(dados), mimetype="image/png")


@app.route("/planilha2", methods=["POST"])
def planilha2():
    memoria = io.BytesIO(request.files["f"].read())
    livro = openpyxl.load_workbook(memoria)
    livro.save(memoria)
    # ok: sg-taint-py-path
    return send_file(memoria, download_name="x.xlsx")


@app.route("/planilha3", methods=["POST"])
def planilha3():
    livro = openpyxl.load_workbook(io.BytesIO(request.files["f"].read()))
    # ruleid: sg-taint-py-path
    return send_file(livro["A"]["1"].value)


@app.route("/memoria-ou-disco")
def memoria_ou_disco():
    alvo = io.BytesIO(b"")
    if request.args.get("disco"):
        alvo = request.args["arquivo"]
    # ruleid: sg-taint-py-path
    return send_file(alvo)


@app.route("/memoria-duas-vezes", methods=["POST"])
def memoria_duas_vezes():
    alvo = io.BytesIO(request.files["f"].read())
    alvo = io.BytesIO(request.files["g"].read())
    # ok: sg-taint-py-path
    return send_file(alvo, mimetype="image/png")


@app.route("/abre-planilha")
def abre_planilha():
    # ruleid: sg-taint-py-xlsx-path
    return openpyxl.load_workbook(request.args["nome"])


@app.route("/abre-enviada", methods=["POST"])
def abre_enviada():
    arquivo = request.files["f"]
    # ok: sg-taint-py-xlsx-path
    a = openpyxl.load_workbook(arquivo)
    # ok: sg-taint-py-xlsx-path
    b = openpyxl.load_workbook(io.BytesIO(request.files["f"].read()))
    # ok: sg-taint-py-xlsx-path
    c = openpyxl.load_workbook(os.path.join("modelos", secure_filename(request.args["nome"])))
    return str((a, b, c))


@app.route("/proxy")
def proxy():
    url = request.args.get("url")
    # ruleid: sg-taint-py-ssrf
    return requests.get(url, timeout=5).text


@app.route("/sair")
def sair():
    proximo = request.args.get("next", "/")
    # ruleid: sg-taint-py-redirect
    return redirect(proximo)


@app.route("/sair2")
def sair2():
    # ok: sg-taint-py-redirect
    return redirect(url_for("busca"))


@app.route("/calc")
def calc():
    expr = request.args["expr"]
    # ruleid: sg-taint-py-eval
    return str(eval(expr))


@app.route("/carregar", methods=["POST"])
def carregar():
    dados = request.get_data()
    # ruleid: sg-taint-py-deserial
    obj = pickle.loads(dados)
    # ok: sg-taint-py-deserial
    cfg = yaml.load(dados, Loader=yaml.SafeLoader)
    return str(obj) + str(cfg)


def sem_requisicao(nome):
    # ok: sg-taint-py-sqli
    db.cursor().execute("SELECT * FROM t WHERE n = '" + nome + "'")

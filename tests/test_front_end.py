"""v5.8: regras de front-end (SG033–SG041)."""

import pytest
from conftest import regras, rodar_custom

import security_gate as sg


def acusa(projeto, nome, codigo, regra):
    return regra in regras(rodar_custom(projeto({nome: codigo})))


# --- SG033: XSS ------------------------------------------------------------------ #
@pytest.mark.parametrize("nome, codigo, esperado", [
    ("a.jsx", "<div dangerouslySetInnerHTML={{ __html: post.corpo }} />\n", True),
    ("a.jsx", "<div dangerouslySetInnerHTML={{ __html: '<br/>' }} />\n", False),
    ("a.jsx", "<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />\n",
     False),
    ("a.js", "el.innerHTML = nome;\n", True),
    ("a.js", "el.innerHTML = `<b>${nome}</b>`;\n", True),
    ("a.js", "el.innerHTML += '<li>' + item + '</li>';\n", True),
    ("a.js", "el.innerHTML = '';\n", False),
    ("a.js", 'el.innerHTML = "<b>Carregando...</b>"\n', False),
    ("a.js", "if (el.innerHTML == x) {}\n", False),
    ("a.js", "el.insertAdjacentHTML('beforeend', linha)\n", True),
    ("a.js", "el.insertAdjacentHTML('beforeend', '<hr>')\n", False),
    ("a.js", "document.write(dados)\n", True),
    ("a.js", "$('#saida').html(resposta)\n", True),
    ("a.js", "const atual = $('#saida').html()\n", False),
    ("a.vue", '<div v-html="comentario"></div>\n', True),
    ("a.svelte", "<p>{@html texto}</p>\n", True),
    ("a.ts", "this.s.bypassSecurityTrustHtml(valor)\n", True),
    ("a.js", "el.textContent = nome;\n", False),
    ("a.js", "// el.innerHTML = nome;\n", False),
])
def test_xss(projeto, nome, codigo, esperado):
    assert acusa(projeto, nome, codigo, "SG033") is esperado


# --- SG034: eval -------------------------------------------------------------- #
@pytest.mark.parametrize("codigo, esperado", [
    ("const r = eval(entrada)\n", True),
    ("const f = new Function('a', corpo)\n", True),
    ("setTimeout('atualizar()', 1000)\n", True),
    ("setTimeout(() => atualizar(), 1000)\n", False),
    ("await page.evaluate(() => 1)\n", False),
    ("await redis.eval(script)\n", False),
])
def test_eval(projeto, codigo, esperado):
    assert acusa(projeto, "a.js", codigo, "SG034") is esperado


# --- SG035: token no localStorage ------------------------------------------------- #
@pytest.mark.parametrize("codigo, esperado", [
    ("localStorage.setItem('token', resp.token)\n", True),
    ("sessionStorage.setItem(`access_token`, t)\n", True),
    ("localStorage.setItem('userPassword', senha)\n", True),
    ("localStorage.authToken = t\n", True),
    ("localStorage['jwt'] = t\n", True),
    ("localStorage.setItem('tema', 'escuro')\n", False),
    ("const t = localStorage.getItem('token')\n", False),
])
def test_token_no_storage(projeto, codigo, esperado):
    assert acusa(projeto, "a.ts", codigo, "SG035") is esperado


# --- SG036 / SG037: postMessage -------------------------------------------------- #
def test_ouvinte_sem_origin(projeto):
    codigo = "window.addEventListener('message', (e) => {\n  executar(e.data)\n})\n"
    (f,) = [f for f in rodar_custom(projeto({"a.js": codigo})) if f.rule == "SG036"]
    assert f.line == 1


@pytest.mark.parametrize("codigo", [
    "window.addEventListener('message', (e) => {\n"
    "  if (e.origin !== 'https://x.com') return\n})\n",
    # Web Worker: mensagem vem da própria página
    "self.addEventListener('message', (e) => { self.postMessage(e.data * 2) })\n",
])
def test_ouvinte_protegido_ou_worker(projeto, codigo):
    assert not acusa(projeto, "a.js", codigo, "SG036")


@pytest.mark.parametrize("codigo, esperado", [
    ("parent.postMessage({ token }, '*')\n", True),
    ("parent.postMessage(dados, 'https://meu.site')\n", False),
    ("worker.postMessage(dados)\n", False),
])
def test_post_message_estrela(projeto, codigo, esperado):
    assert acusa(projeto, "a.js", codigo, "SG037") is esperado


# --- SG038: SRI ------------------------------------------------------------------ #
@pytest.mark.parametrize("html, esperado", [
    ('<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0"></script>', True),
    ('<script src="//unpkg.com/htmx.org@1.9.0"></script>', True),
    ('<script\n  src="https://cdn.jsdelivr.net/npm/x@1"\n  defer>\n</script>', True),
    ('<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0" '
     'integrity="sha384-abc" crossorigin="anonymous"></script>', False),
    ('<script src="/static/app.js"></script>', False),
    ("<script src=\"{{ url_for('static', filename='a.js') }}\"></script>", False),
    ('<script async src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>', False),
    ('<script src="https://js.stripe.com/v3/"></script>', False),
    ('<!-- <script src="https://cdn.jsdelivr.net/npm/x@1"></script> -->', False),
])
def test_sri(projeto, html, esperado):
    assert acusa(projeto, "templates/base.html", html + "\n", "SG038") is esperado


def test_sri_linha_certa(projeto):
    html = "<html>\n<!-- a\nb -->\n<head>\n<script src='https://cdn.x.com/a.js'></script>\n"
    (f,) = rodar_custom(projeto({"index.html": html}))
    assert (f.rule, f.line) == ("SG038", 5)


# --- SG039: open redirect -------------------------------------------------------- #
@pytest.mark.parametrize("codigo, esperado", [
    ("window.location.href = new URLSearchParams(location.search).get('next')\n", True),
    ("location.assign(searchParams.get('redirect'))\n", True),
    ("router.push(router.query.returnTo)\n", True),
    ("window.location.href = '/painel'\n", False),
    ("const location = new URLSearchParams(window.location.search)\n", False),
])
def test_open_redirect_front(projeto, codigo, esperado):
    assert acusa(projeto, "a.js", codigo, "SG039") is esperado


# --- SG040: http:// -------------------------------------------------------------- #
@pytest.mark.parametrize("codigo, esperado", [
    ("fetch('http://api.meusite.com/dados')\n", True),
    ("axios.post(`http://api.meusite.com/x`, d)\n", True),
    ("new WebSocket('ws://chat.meusite.com')\n", True),
    ("fetch('https://api.meusite.com/dados')\n", False),
    ("fetch('http://localhost:5000/api')\n", False),
    ("fetch('http://127.0.0.1:8000/api')\n", False),
    ("fetch('http://api.local/x')\n", False),
])
def test_http_sem_criptografia(projeto, codigo, esperado):
    assert acusa(projeto, "a.js", codigo, "SG040") is esperado


# --- SG041: source maps ---------------------------------------------------------- #
@pytest.mark.parametrize("nome, codigo, esperado", [
    ("next.config.js", "module.exports = { productionBrowserSourceMaps: true }\n", True),
    ("vite.config.ts", "export default { build: { sourcemap: true } }\n", True),
    ("vite.config.ts", "export default { build: { sourcemap: 'hidden' } }\n", False),
    ("src/outro.js", "const cfg = { sourcemap: true }\n", False),
])
def test_source_maps(projeto, nome, codigo, esperado):
    assert acusa(projeto, nome, codigo, "SG041") is esperado


# --- menos ruído ----------------------------------------------------------------- #
def test_minificado_so_procura_segredo(projeto):
    raiz = projeto({
        "static/jquery.min.js": "a.innerHTML=b;eval(c);document.write(d)\n",
        "static/app.min.js": "const k='AIzaSyA1234567890abcdefghijklmnopqrstuv'\n",  # gate: ignore SG011 gcp-api-key (chave falsa de propósito: o teste prova que a regra pega)
    })
    assert regras(rodar_custom(raiz)) == {"SG011"}


@pytest.mark.parametrize("pasta", [".next", ".nuxt", ".svelte-kit", "coverage"])
def test_pasta_de_build_ignorada(projeto, pasta):
    assert rodar_custom(projeto({f"{pasta}/x.js": "eval(x)\n"})) == []


def test_categorias():
    def cat(regra):
        return sg.issue_category(sg.Finding("custom", "MEDIUM", sg.RULE_INFO[regra][1],
                                            "a.js", 1, regra))
    assert cat("SG033") == "xss"
    assert cat("SG010") == "xss"
    assert cat("SG034") == "code-eval"
    assert cat("SG035") == "token-storage"
    assert cat("SG036") == cat("SG037") == "postmessage"
    assert cat("SG038") == "sri"
    assert cat("SG039") == "open-redirect"


@pytest.mark.parametrize("codigo", [
    "if (!x) { el.innerHTML = '<span>Nada aqui</span>'; return; }\n",
    "try { el.innerHTML = '<i>erro</i>' } catch (e) {}\n",
])
def test_texto_fixo_com_mais_codigo_na_linha(projeto, codigo):
    assert not acusa(projeto, "a.js", codigo, "SG033")


def test_texto_fixo_com_outra_aspa_dentro(projeto):
    codigo = """el.innerHTML = '<span style="opacity:.7">Indisponível</span>';\n"""
    assert not acusa(projeto, "a.js", codigo, "SG033")

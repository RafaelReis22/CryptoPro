// CryptoPro · laboratório. JS puro, sem build; toda a criptografia roda no servidor Java.
"use strict";

const ABAS = ["cifrar", "hash", "assinatura", "jwt", "ataques"];
const ABA_PADRAO = "jwt";

const $ = (id) => document.getElementById(id);
const umaCasa = new Intl.NumberFormat("pt-BR", { maximumFractionDigits: 1 });
const inteiro = new Intl.NumberFormat("pt-BR");
const dataHora = new Intl.DateTimeFormat("pt-BR", { dateStyle: "short", timeStyle: "short" });

// ---------- utilidades ----------

function el(tag, props = {}, ...filhos) {
  const node = document.createElement(tag);
  for (const [chave, valor] of Object.entries(props)) {
    if (chave in node) node[chave] = valor;
    else node.setAttribute(chave, valor);
  }
  for (const filho of filhos.flat()) if (filho != null) node.append(filho);
  return node;
}

async function api(caminho, corpo = {}) {
  const resposta = await fetch(caminho, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(corpo),
  });
  const dados = await resposta.json().catch(() => ({}));
  if (!resposta.ok) throw new Error(dados.erro || `Erro ${resposta.status}`);
  return dados;
}

function adiar(fn, ms) {
  let timer;
  return (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => fn(...args), ms);
  };
}

function duracao(ms) {
  if (ms < 0.1) return "menos de 0,1 ms";
  if (ms < 1) return `${umaCasa.format(ms)} ms`;
  if (ms < 1000) return `${inteiro.format(Math.round(ms))} ms`;
  if (ms < 60_000) return `${umaCasa.format(ms / 1000)} s`;
  if (ms < 3_600_000) return `${inteiro.format(Math.round(ms / 60_000))} min`;
  return `${umaCasa.format(ms / 3_600_000)} h`;
}

const ICONE_OK = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" aria-hidden="true"><path d="m5 12 5 5 9-10"/></svg>';
const ICONE_ERRO = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18"/></svg>';

function icone(ok) {
  const span = el("span");
  span.innerHTML = ok ? ICONE_OK : ICONE_ERRO; // SVG fixo, sem dado do usuário
  return span.firstChild;
}

function status(ok, texto) {
  return el("div", { className: `status ${ok ? "status-ok" : "status-erro"}` }, icone(ok), texto);
}

function etiqueta(tipo, texto) {
  return el("span", { className: `etiqueta${tipo ? ` etiqueta-${tipo}` : ""}` }, tipo ? icone(tipo === "ok") : null, texto);
}

let avisoTimer;
function avisar(texto) {
  const aviso = $("aviso");
  aviso.textContent = texto;
  aviso.hidden = false;
  clearTimeout(avisoTimer);
  avisoTimer = setTimeout(() => { aviso.hidden = true; }, 2600);
}

async function executar(botao, acao) {
  if (botao) botao.disabled = true;
  try {
    await acao();
  } catch (erro) {
    avisar(erro.message);
  } finally {
    if (botao) botao.disabled = false;
  }
}

function resumirChave(chave) {
  return `${chave.slice(0, 24)}…${chave.slice(-8)}`;
}

// ---------- abas ----------

function mostrarAba() {
  const pedida = location.hash.slice(1);
  const aba = ABAS.includes(pedida) ? pedida : ABA_PADRAO;
  for (const nome of ABAS) $(`painel-${nome}`).hidden = nome !== aba;
  for (const link of document.querySelectorAll("[data-aba]")) {
    if (link.dataset.aba === aba) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  document.title = `CryptoPro · ${document.querySelector(`[data-aba="${aba}"]`).textContent}`;
}

// ---------- JWT ----------

function colorirToken(token) {
  const classes = ["cor-cabecalho", "cor-payload", "cor-assinatura"];
  const nodes = [];
  token.split(".").forEach((parte, i) => {
    if (i > 0) nodes.push(el("span", { className: "ponto" }, "."));
    nodes.push(el("span", { className: classes[Math.min(i, 2)] }, parte));
  });
  nodes.push("\n"); // mantém a altura igual à da textarea quando termina em quebra
  $("jwt-cores").replaceChildren(...nodes);
}

function jsonComDatas(objeto) {
  if (typeof objeto !== "object" || objeto === null) return [String(objeto)];
  const linhas = JSON.stringify(objeto, null, 2).split("\n");
  return linhas.flatMap((linha, i) => {
    const fim = i < linhas.length - 1 ? "\n" : "";
    const match = linha.match(/^\s+"(iat|exp|nbf)": (\d+)/);
    if (!match) return [linha + fim];
    const data = dataHora.format(new Date(Number(match[2]) * 1000));
    return [linha, el("span", { className: "comentario" }, `  // ${data}`), fim];
  });
}

function limparJwt(mensagem) {
  $("jwt-cabecalho").textContent = "—";
  $("jwt-payload").textContent = "—";
  $("jwt-etiquetas").replaceChildren(...(mensagem ? [etiqueta("erro", mensagem)] : []));
}

async function inspecionarJwt() {
  const token = $("jwt-token").value.trim();
  colorirToken($("jwt-token").value);
  atualizarDicaSegredo();
  if (!token) return limparJwt();
  try {
    const r = await api("/api/jwt/inspecionar", { token, segredo: $("jwt-segredo").value });
    $("jwt-cabecalho").replaceChildren(...jsonComDatas(r.cabecalho));
    $("jwt-payload").replaceChildren(...jsonComDatas(r.payload));
    const etiquetas = [];
    if (r.situacao === "ASSINATURA_INVALIDA") {
      etiquetas.push(etiqueta("ok", "JWT decodificado"), etiqueta("erro", "Assinatura inválida"));
    } else {
      etiquetas.push(etiqueta("ok", "JWT válido"), etiqueta("ok", "Assinatura verificada"));
      const exp = r.payload && typeof r.payload.exp === "number" ? r.payload.exp * 1000 : null;
      if (r.situacao === "EXPIRADO") etiquetas.push(etiqueta("erro", "Expirado"));
      else if (exp) etiquetas.push(etiqueta(null, `Expira em ${duracao(exp - Date.now())}`));
    }
    $("jwt-etiquetas").replaceChildren(...etiquetas);
  } catch (erro) {
    limparJwt(erro.message);
  }
}

function atualizarDicaSegredo() {
  const bytes = new TextEncoder().encode($("jwt-segredo").value).length;
  const dica = $("jwt-segredo-dica");
  const ok = bytes >= 32;
  dica.textContent = ok ? `Chave aceita · ${bytes} bytes` : `Chave curta: ${bytes} de no mínimo 32 bytes`;
  dica.classList.toggle("dica-erro", !ok);
}

async function gerarJwt({ sub = "rafael", cargo = "admin", minutos = 60 } = {}) {
  const r = await api("/api/jwt/gerar", { sub, cargo, minutos, segredo: $("jwt-segredo").value });
  $("jwt-token").value = r.token;
  trocarModoJwt("decodificar");
  await inspecionarJwt();
}

function trocarModoJwt(modo) {
  for (const botao of document.querySelectorAll("[data-modo-jwt]")) {
    botao.setAttribute("aria-pressed", String(botao.dataset.modoJwt === modo));
  }
  $("jwt-decodificar").hidden = modo !== "decodificar";
  $("jwt-form").hidden = modo !== "gerar";
}

function ligarJwt() {
  const reinspecionar = adiar(inspecionarJwt, 250);
  $("jwt-token").addEventListener("input", () => { colorirToken($("jwt-token").value); reinspecionar(); });
  $("jwt-token").addEventListener("scroll", () => { $("jwt-cores").scrollTop = $("jwt-token").scrollTop; });
  $("jwt-segredo").addEventListener("input", () => { atualizarDicaSegredo(); reinspecionar(); });
  $("jwt-exemplo").addEventListener("click", (e) => executar(e.currentTarget, () => gerarJwt()));
  for (const botao of document.querySelectorAll("[data-modo-jwt]")) {
    botao.addEventListener("click", () => trocarModoJwt(botao.dataset.modoJwt));
  }
  $("jwt-form").addEventListener("submit", (e) => {
    e.preventDefault();
    executar(e.submitter, () => gerarJwt({
      sub: $("jwt-sub").value,
      cargo: $("jwt-cargo").value,
      minutos: Number($("jwt-minutos").value),
    }));
  });
  atualizarDicaSegredo();
  executar(null, () => gerarJwt());
}

// ---------- cifrar ----------

const cifra = { algoritmo: "aes", ultima: null };

function trocarAlgoritmo(algoritmo) {
  cifra.algoritmo = algoritmo;
  cifra.ultima = null;
  for (const aba of document.querySelectorAll("[data-algoritmo]")) {
    aba.setAttribute("aria-selected", String(aba.dataset.algoritmo === algoritmo));
  }
  $("cifra-campo-chave").hidden = algoritmo !== "aes";
  $("cifra-campo-rsa").hidden = algoritmo !== "rsa";
  $("cifra-decifrar").disabled = true;
  $("cifra-saida").replaceChildren(el("span", { className: "discreto" }, "Cifre uma mensagem para ver o resultado."));
  $("cifra-partes").replaceChildren();
  $("cifra-status").replaceChildren();
  $("cifra-nota").textContent = "";
}

function parte(classe, titulo, detalhe) {
  return el("div", { className: "parte" },
    el("strong", { className: classe }, el("span", { className: "quadradinho", "aria-hidden": "true" }), titulo),
    el("span", { className: "discreto" }, detalhe));
}

function bytesBase64(base64) {
  return Math.floor((base64.replace(/=+$/, "").length * 3) / 4);
}

async function cifrar() {
  const texto = $("cifra-texto").value;
  if (cifra.algoritmo === "aes") {
    const r = await api("/api/aes/cifrar", { texto, chave: $("cifra-chave").value.trim() || null });
    cifra.ultima = r;
    $("cifra-chave").value = r.chave;
    $("cifra-saida").replaceChildren(
      el("span", { className: "cor-assinatura" }, r.iv), el("span", { className: "ponto" }, ":"),
      el("span", { className: "cor-payload" }, r.cifrado));
    $("cifra-partes").replaceChildren(
      parte("cor-assinatura", "IV · 16 bytes", "Aleatório, muda a cada vez"),
      parte("cor-payload", `Texto cifrado · ${bytesBase64(r.cifrado)} bytes`, "Padding PKCS5"));
    $("cifra-nota").textContent = "Cifre de novo e o resultado muda: o IV aleatório impede que mensagens iguais gerem o mesmo texto cifrado.";
  } else {
    const r = await api("/api/rsa/cifrar", { texto });
    cifra.ultima = r;
    $("cifra-saida").replaceChildren(el("span", { className: "cor-payload" }, r.cifrado));
    $("cifra-partes").replaceChildren(
      parte("cor-payload", "Texto cifrado · 256 bytes", "RSA-OAEP com SHA-256"),
      parte("cor-assinatura", "Chave pública", resumirChave(r.chavePublica)));
    $("cifra-nota").textContent = "Cifre de novo e o resultado muda: o OAEP mistura bytes aleatórios a cada vez.";
  }
  $("cifra-status").replaceChildren();
  $("cifra-decifrar").disabled = false;
}

async function decifrar() {
  if (!cifra.ultima) return;
  const r = cifra.algoritmo === "aes"
    ? await api("/api/aes/decifrar", { cifrado: cifra.ultima.cifrado, iv: cifra.ultima.iv, chave: $("cifra-chave").value.trim() })
    : await api("/api/rsa/decifrar", { cifrado: cifra.ultima.cifrado });
  const igual = r.texto === $("cifra-texto").value;
  $("cifra-status").replaceChildren(status(true, igual ? "Decifrado de volta: texto idêntico" : `Decifrado: “${r.texto}”`));
}

function ligarCifra() {
  for (const aba of document.querySelectorAll("[data-algoritmo]")) {
    aba.addEventListener("click", () => trocarAlgoritmo(aba.dataset.algoritmo));
  }
  $("cifra-form").addEventListener("submit", (e) => { e.preventDefault(); executar(e.submitter, cifrar); });
  $("cifra-decifrar").addEventListener("click", (e) => executar(e.currentTarget, async () => {
    try {
      await decifrar();
    } catch (erro) {
      $("cifra-status").replaceChildren(status(false, erro.message));
    }
  }));
  $("cifra-gerar-chave").addEventListener("click", (e) => executar(e.currentTarget, async () => {
    $("cifra-chave").value = (await api("/api/aes/chave")).chave;
  }));
  $("cifra-novo-par").addEventListener("click", (e) => executar(e.currentTarget, async () => {
    await api("/api/rsa/chaves");
    trocarAlgoritmo("rsa");
    avisar("Novo par de chaves gerado. Cifras antigas não abrem mais.");
  }));
}

// ---------- hash ----------

const hash = { ultimo: null };

async function gerarHashes() {
  const r = await api("/api/hash", { senha: $("hash-senha").value });
  hash.ultimo = r;
  $("hash-sha").textContent = r.sha256;
  $("hash-sha-nota").textContent = `Calculado em ${duracao(r.sha256Ms)}. A mesma senha sempre dá o mesmo hash, então tabelas prontas quebram na hora.`;
  $("hash-sal").textContent = r.sal;
  $("hash-pbkdf2").textContent = r.pbkdf2;
  $("hash-selo").textContent = `Recomendado · ${inteiro.format(r.iteracoes)} iterações`;
  $("hash-pbkdf2-nota").textContent = `Calculado em ${duracao(r.pbkdf2Ms)} de propósito: lento para quem ataca. Gere de novo e o sal muda, o hash também.`;
  $("conferir-botao").disabled = false;
  $("conferir-status").replaceChildren();
}

async function conferir() {
  const r = await api("/api/hash/conferir", { senha: $("conferir-senha").value, sal: hash.ultimo.sal, hash: hash.ultimo.pbkdf2 });
  $("conferir-status").replaceChildren(r.confere
    ? status(true, "Senha correta: o hash bate")
    : status(false, "Senha diferente: o hash não bate"));
}

function ligarHash() {
  $("hash-form").addEventListener("submit", (e) => { e.preventDefault(); executar(e.submitter, gerarHashes); });
  $("conferir-form").addEventListener("submit", (e) => { e.preventDefault(); executar(e.submitter, conferir); });
}

// ---------- assinatura ----------

const assinatura = { atual: null };

async function assinar() {
  const r = await api("/api/assinatura/assinar", { mensagem: $("assinar-msg").value });
  assinatura.atual = r.assinatura;
  $("assinar-saida").textContent = r.assinatura;
  $("assinar-publica").textContent = resumirChave(r.chavePublica);
  $("assinar-status").replaceChildren(status(true, "Assinatura válida para esta mensagem e esta chave pública"));
}

async function verificarAssinatura() {
  if (!assinatura.atual || !$("assinar-msg").value) return;
  const r = await api("/api/assinatura/verificar", { mensagem: $("assinar-msg").value, assinatura: assinatura.atual });
  $("assinar-status").replaceChildren(r.valida
    ? status(true, "Assinatura válida para esta mensagem e esta chave pública")
    : status(false, "Assinatura inválida: a mensagem foi alterada depois de assinada"));
}

function ligarAssinatura() {
  $("assinar-form").addEventListener("submit", (e) => { e.preventDefault(); executar(e.submitter, assinar); });
  $("assinar-msg").addEventListener("input", adiar(() => executar(null, verificarAssinatura), 300));
  $("assinar-novo-par").addEventListener("click", (e) => executar(e.currentTarget, async () => {
    const r = await api("/api/rsa/chaves");
    $("assinar-publica").textContent = resumirChave(r.chavePublica);
    await verificarAssinatura();
    avisar("Novo par de chaves: assinaturas antigas deixam de valer.");
  }));
  executar(null, async () => {
    $("assinar-publica").textContent = resumirChave((await api("/api/rsa/chave-publica")).chavePublica);
  });
}

// ---------- ataques ----------

const DESCRICOES = {
  "Dicionário": "Testa uma lista de senhas comuns, uma por uma.",
  "Força bruta (4 dígitos)": "Tenta todas as combinações de 0000 a 9999.",
  "Rainbow table": "Procura o hash vazado numa tabela de hashes prontos.",
};

function cartaoAtaque(r, armazenamento) {
  const lento = armazenamento === "pbkdf2";
  let trilha;
  let resumo;
  let nota;
  if (r.ataque === "Rainbow table") {
    trilha = lento ? "hash com sal → não está na tabela" : "hash vazado → tabela de senhas comuns";
    resumo = r.quebrada ? `Quebrada na hora: “${r.senhaEncontrada}” estava na tabela` : "Resistiu: o hash não está na tabela";
    nota = lento ? "Com sal, cada usuário tem um hash único e a tabela pronta não serve." : "Sem sal, o mesmo hash serve para todo mundo que usa essa senha.";
  } else if (r.estimado) {
    trilha = `${inteiro.format(r.tentativas)} de 10.000 tentativas, como amostra`;
    resumo = `Levaria ~${duracao(r.milissegundos)} para testar todas`;
    nota = "Com PBKDF2 cada tentativa custa caro: o ataque parou na amostra e o tempo total foi projetado.";
  } else {
    trilha = `${inteiro.format(r.tentativas)} ${r.tentativas === 1 ? "tentativa" : "tentativas"} em ${duracao(r.milissegundos)}`;
    resumo = r.quebrada ? `Quebrada: “${r.senhaEncontrada}”` : "Resistiu: a senha não estava entre as testadas";
    nota = lento ? "Cada tentativa passa por 310.000 iterações do PBKDF2." : "Com SHA-256 puro, milhares de tentativas por segundo.";
  }
  return el("section", { className: "cartao ataque" },
    el("h2", {}, r.ataque),
    el("p", { className: "descricao" }, DESCRICOES[r.ataque] || ""),
    el("div", { className: "trilha" }, trilha),
    status(!r.quebrada, resumo),
    el("p", { className: "discreto" }, nota));
}

async function atacar() {
  const armazenamento = document.querySelector("input[name=armazenamento]:checked").value;
  const resultados = $("ataque-resultados");
  resultados.classList.add("carregando");
  $("ataque-botao").textContent = armazenamento === "pbkdf2" ? "Rodando… (PBKDF2 é lento)" : "Rodando…";
  try {
    const r = await api("/api/ataques", { senha: $("ataque-senha").value, armazenamento });
    resultados.replaceChildren(...r.resultados.map((res) => cartaoAtaque(res, r.armazenamento)));
  } finally {
    resultados.classList.remove("carregando");
    $("ataque-botao").textContent = "Rodar os três ataques";
  }
}

function ligarAtaques() {
  $("ataque-form").addEventListener("submit", (e) => { e.preventDefault(); executar($("ataque-botao"), atacar); });
}

// ---------- início ----------

function ligarCopiar() {
  for (const botao of document.querySelectorAll("[data-copiar]")) {
    botao.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText($(botao.dataset.copiar).textContent);
        avisar("Copiado.");
      } catch {
        avisar("Não foi possível copiar.");
      }
    });
  }
}

addEventListener("hashchange", mostrarAba);
mostrarAba();
ligarJwt();
ligarCifra();
ligarHash();
ligarAssinatura();
ligarAtaques();
ligarCopiar();

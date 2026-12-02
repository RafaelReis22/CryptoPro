package br.com.crypto.pro.web;

import br.com.crypto.pro.identidade.ServicoToken;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Function;

/**
 * Servidor HTTP do laboratório, usando só o servidor embutido do JDK.
 * <p>
 * Todas as rotas de {@code /api} recebem e devolvem JSON via POST; a página
 * (HTML, CSS e JS de {@code /web} no classpath) é servida em {@code /}.
 * Rode com {@code mvn compile exec:java -Dexec.mainClass=br.com.crypto.pro.web.ServidorWeb}
 * (porta pela variável {@code PORT}, padrão 8080).
 */
public final class ServidorWeb {

    private static final int MAX_CORPO_BYTES = 16 * 1024;
    private static final Map<String, String> ARQUIVOS = Map.of(
            "/", "index.html",
            "/index.html", "index.html",
            "/app.js", "app.js",
            "/styles.css", "styles.css");

    private final HttpServer servidor;
    private final ExecutorService executor;
    private final ObjectMapper json = new ObjectMapper();
    private final Map<String, Function<JsonNode, Object>> rotas = new LinkedHashMap<>();

    private ServidorWeb(HttpServer servidor, Laboratorio lab) {
        this.servidor = servidor;
        // PBKDF2 leva centenas de ms por chamada: algumas threads evitam fila.
        this.executor = Executors.newFixedThreadPool(4);
        servidor.setExecutor(executor);
        registrarRotas(lab);
        servidor.createContext("/api/", this::atenderApi);
        servidor.createContext("/", this::atenderArquivo);
    }

    public static ServidorWeb iniciar(int porta) throws IOException {
        ServidorWeb web = new ServidorWeb(HttpServer.create(new InetSocketAddress(porta), 0), new Laboratorio());
        web.servidor.start();
        return web;
    }

    public int porta() {
        return servidor.getAddress().getPort();
    }

    public void parar() {
        servidor.stop(0);
        executor.shutdownNow();
    }

    private void registrarRotas(Laboratorio lab) {
        rotas.put("/api/aes/chave", c -> lab.novaChaveAes());
        rotas.put("/api/aes/cifrar", c -> lab.cifrarAes(texto(c, "texto"), texto(c, "chave")));
        rotas.put("/api/aes/decifrar", c -> lab.decifrarAes(texto(c, "cifrado"), texto(c, "chave"), texto(c, "iv")));
        rotas.put("/api/rsa/chaves", c -> lab.novoParDeChaves());
        rotas.put("/api/rsa/chave-publica", c -> lab.chavePublica());
        rotas.put("/api/rsa/cifrar", c -> lab.cifrarRsa(texto(c, "texto")));
        rotas.put("/api/rsa/decifrar", c -> lab.decifrarRsa(texto(c, "cifrado")));
        rotas.put("/api/hash", c -> lab.hashes(texto(c, "senha")));
        rotas.put("/api/hash/conferir", c -> lab.conferir(texto(c, "senha"), texto(c, "sal"), texto(c, "hash")));
        rotas.put("/api/assinatura/assinar", c -> lab.assinar(texto(c, "mensagem")));
        rotas.put("/api/assinatura/verificar", c -> lab.verificar(texto(c, "mensagem"), texto(c, "assinatura")));
        rotas.put("/api/jwt/gerar", c -> lab.gerarToken(texto(c, "sub"), texto(c, "cargo"), texto(c, "segredo"),
                c.path("minutos").asInt(60)));
        rotas.put("/api/jwt/inspecionar", c -> inspecao(lab.inspecionar(texto(c, "token"), texto(c, "segredo"))));
        rotas.put("/api/ataques", c -> lab.atacar(texto(c, "senha"), texto(c, "armazenamento")));
    }

    /** Devolve cabeçalho e payload como objetos JSON (ou texto, se não forem JSON). */
    private ObjectNode inspecao(ServicoToken.InspecaoToken inspecao) {
        ObjectNode saida = json.createObjectNode();
        saida.set("cabecalho", jsonOuTexto(inspecao.cabecalhoJson()));
        saida.set("payload", jsonOuTexto(inspecao.payloadJson()));
        saida.put("situacao", inspecao.situacao().name());
        return saida;
    }

    private JsonNode jsonOuTexto(String conteudo) {
        try {
            return json.readTree(conteudo);
        } catch (JsonProcessingException e) {
            return json.getNodeFactory().textNode(conteudo);
        }
    }

    private void atenderApi(HttpExchange troca) throws IOException {
        try {
            Function<JsonNode, Object> rota = rotas.get(troca.getRequestURI().getPath());
            if (rota == null) {
                enviarErro(troca, 404, "Rota não encontrada.");
            } else if (!"POST".equals(troca.getRequestMethod())) {
                troca.getResponseHeaders().set("Allow", "POST");
                enviarErro(troca, 405, "Use POST nesta rota.");
            } else {
                enviar(troca, 200, "application/json; charset=utf-8", json.writeValueAsBytes(rota.apply(lerCorpo(troca))));
            }
        } catch (RequisicaoInvalida e) {
            enviarErro(troca, e.status(), e.getMessage());
        } catch (RuntimeException e) {
            System.err.println("Erro inesperado em " + troca.getRequestURI() + ": " + e);
            enviarErro(troca, 500, "Erro interno.");
        } finally {
            troca.close();
        }
    }

    private JsonNode lerCorpo(HttpExchange troca) throws IOException {
        byte[] corpo;
        try (InputStream entrada = troca.getRequestBody()) {
            corpo = entrada.readNBytes(MAX_CORPO_BYTES + 1);
        }
        if (corpo.length > MAX_CORPO_BYTES) throw new RequisicaoInvalida(413, "Corpo da requisição muito grande.");
        if (corpo.length == 0) return json.createObjectNode();
        try {
            JsonNode no = json.readTree(corpo);
            if (no == null || !no.isObject()) throw new RequisicaoInvalida("Envie um objeto JSON.");
            return no;
        } catch (JsonProcessingException e) {
            throw new RequisicaoInvalida("JSON inválido.");
        }
    }

    private static String texto(JsonNode corpo, String campo) {
        JsonNode valor = corpo.get(campo);
        if (valor == null || valor.isNull()) return null;
        if (!valor.isTextual()) throw new RequisicaoInvalida("Campo '" + campo + "' deve ser texto.");
        return valor.asText();
    }

    private void atenderArquivo(HttpExchange troca) throws IOException {
        try {
            String arquivo = ARQUIVOS.get(troca.getRequestURI().getPath());
            InputStream recurso = arquivo == null || !"GET".equals(troca.getRequestMethod())
                    ? null
                    : ServidorWeb.class.getResourceAsStream("/web/" + arquivo);
            if (recurso == null) {
                enviar(troca, 404, "text/plain; charset=utf-8", "Não encontrado.".getBytes(StandardCharsets.UTF_8));
                return;
            }
            try (recurso) {
                troca.getResponseHeaders().set("Cache-Control", "no-cache");
                enviar(troca, 200, tipo(arquivo), recurso.readAllBytes());
            }
        } finally {
            troca.close();
        }
    }

    private static String tipo(String arquivo) {
        if (arquivo.endsWith(".html")) return "text/html; charset=utf-8";
        if (arquivo.endsWith(".css")) return "text/css; charset=utf-8";
        return "text/javascript; charset=utf-8";
    }

    private void enviarErro(HttpExchange troca, int status, String mensagem) throws IOException {
        enviar(troca, status, "application/json; charset=utf-8", json.writeValueAsBytes(Map.of("erro", mensagem)));
    }

    private static void enviar(HttpExchange troca, int status, String tipo, byte[] corpo) throws IOException {
        troca.getResponseHeaders().set("Content-Type", tipo);
        troca.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        troca.sendResponseHeaders(status, corpo.length);
        try (OutputStream saida = troca.getResponseBody()) {
            saida.write(corpo);
        }
    }

    public static void main(String[] args) throws IOException {
        int porta = Integer.parseInt(System.getenv().getOrDefault("PORT", "8080"));
        ServidorWeb web = iniciar(porta);
        System.out.println("Laboratório CryptoPro em http://localhost:" + web.porta() + "/");
    }
}

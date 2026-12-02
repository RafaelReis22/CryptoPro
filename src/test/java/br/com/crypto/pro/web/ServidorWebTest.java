package br.com.crypto.pro.web;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import static org.assertj.core.api.Assertions.assertThat;

class ServidorWebTest {

    private static final String SEGREDO = "chave-de-exemplo-com-pelo-menos-256-bits";

    private final HttpClient cliente = HttpClient.newHttpClient();
    private final ObjectMapper json = new ObjectMapper();
    private ServidorWeb servidor;

    @BeforeEach
    void iniciar() throws Exception {
        servidor = ServidorWeb.iniciar(0);
    }

    @AfterEach
    void parar() {
        servidor.parar();
    }

    private URI uri(String caminho) {
        return URI.create("http://localhost:" + servidor.porta() + caminho);
    }

    private HttpResponse<String> post(String caminho, String corpo) throws Exception {
        HttpRequest req = HttpRequest.newBuilder(uri(caminho))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(corpo))
                .build();
        return cliente.send(req, HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> get(String caminho) throws Exception {
        return cliente.send(HttpRequest.newBuilder(uri(caminho)).GET().build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void geraEInspecionaJwtPelaApi() throws Exception {
        HttpResponse<String> gerado = post("/api/jwt/gerar",
                "{\"sub\":\"rafael\",\"cargo\":\"admin\",\"segredo\":\"" + SEGREDO + "\",\"minutos\":30}");
        String token = json.readTree(gerado.body()).get("token").asText();

        HttpResponse<String> resposta = post("/api/jwt/inspecionar",
                "{\"token\":\"" + token + "\",\"segredo\":\"" + SEGREDO + "\"}");
        JsonNode corpo = json.readTree(resposta.body());

        assertThat(gerado.statusCode()).isEqualTo(200);
        assertThat(resposta.statusCode()).isEqualTo(200);
        assertThat(corpo.at("/cabecalho/alg").asText()).isEqualTo("HS256");
        assertThat(corpo.at("/payload/sub").asText()).isEqualTo("rafael");
        assertThat(corpo.get("situacao").asText()).isEqualTo("VALIDO");
    }

    @Test
    void cifraEDecifraAesPelaApi() throws Exception {
        JsonNode cifra = json.readTree(post("/api/aes/cifrar", "{\"texto\":\"olá\"}").body());

        HttpResponse<String> decifrado = post("/api/aes/decifrar", json.writeValueAsString(cifra));

        assertThat(json.readTree(decifrado.body()).get("texto").asText()).isEqualTo("olá");
    }

    @Test
    void devolveResultadosDosAtaquesComoLista() throws Exception {
        JsonNode corpo = json.readTree(post("/api/ataques", "{\"senha\":\"0765\",\"armazenamento\":\"sha256\"}").body());

        assertThat(corpo.get("resultados")).hasSize(3);
        assertThat(corpo.at("/resultados/1/ataque").asText()).isEqualTo("Força bruta (4 dígitos)");
        assertThat(corpo.at("/resultados/1/senhaEncontrada").asText()).isEqualTo("0765");
    }

    @Test
    void respondeErrosEmJsonComStatusCorreto() throws Exception {
        HttpResponse<String> semCampo = post("/api/hash", "{}");
        HttpResponse<String> invalido = post("/api/hash", "não é json");
        HttpResponse<String> tipoErrado = post("/api/hash", "{\"senha\":123}");
        HttpResponse<String> grande = post("/api/hash", "{\"senha\":\"" + "x".repeat(20_000) + "\"}");

        assertThat(semCampo.statusCode()).isEqualTo(400);
        assertThat(json.readTree(semCampo.body()).get("erro").asText()).contains("senha");
        assertThat(invalido.statusCode()).isEqualTo(400);
        assertThat(tipoErrado.statusCode()).isEqualTo(400);
        assertThat(grande.statusCode()).isEqualTo(413);
        assertThat(get("/api/hash").statusCode()).isEqualTo(405);
        assertThat(post("/api/nada", "{}").statusCode()).isEqualTo(404);
    }

    @Test
    void serveSoOsArquivosDaPagina() throws Exception {
        HttpResponse<String> pagina = get("/");

        assertThat(pagina.statusCode()).isEqualTo(200);
        assertThat(pagina.headers().firstValue("Content-Type")).contains("text/html; charset=utf-8");
        assertThat(pagina.body()).contains("CryptoPro");
        assertThat(get("/app.js").statusCode()).isEqualTo(200);
        assertThat(get("/styles.css").statusCode()).isEqualTo(200);
        assertThat(get("/../pom.xml").statusCode()).isEqualTo(404);
    }
}

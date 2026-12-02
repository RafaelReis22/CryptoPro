package br.com.crypto.pro.identidade;

import io.jsonwebtoken.Claims;
import org.junit.jupiter.api.Test;

import java.security.Key;
import java.time.Duration;

import static org.assertj.core.api.Assertions.*;

class ServicoTokenTest {

    @Test
    void gerarTokenDeveRetornarStringNaoVazia() {
        String token = ServicoToken.gerarToken("user_01", "ADMIN");
        assertThat(token).isNotBlank();
    }

    @Test
    void decodificarTokenDeveRetornarSubjectCorreto() {
        String token = ServicoToken.gerarToken("user_42", "USER");
        Claims claims = ServicoToken.decodificarToken(token);
        assertThat(claims.getSubject()).isEqualTo("user_42");
    }

    @Test
    void decodificarTokenDeveRetornarCargoCorreto() {
        String token = ServicoToken.gerarToken("user_01", "MANAGER");
        Claims claims = ServicoToken.decodificarToken(token);
        assertThat(claims.get("cargo")).isEqualTo("MANAGER");
    }

    @Test
    void tokenDeveConterClaimDeProjeto() {
        String token = ServicoToken.gerarToken("user_01", "ADMIN");
        Claims claims = ServicoToken.decodificarToken(token);
        assertThat(claims.get("projeto")).isEqualTo("CryptoPro Especialista");
    }

    @Test
    void tokenDeveConterDataDeExpiracao() {
        String token = ServicoToken.gerarToken("user_01", "ADMIN");
        Claims claims = ServicoToken.decodificarToken(token);
        assertThat(claims.getExpiration()).isNotNull().isInTheFuture();
    }

    private static final Key CHAVE = ServicoToken.chaveDeSegredo("chave-de-exemplo-com-pelo-menos-256-bits");

    @Test
    void inspecionarDecodificaPartesEConfirmaAssinatura() {
        String token = ServicoToken.gerarToken("rafael", "admin", CHAVE, Duration.ofMinutes(5));

        ServicoToken.InspecaoToken inspecao = ServicoToken.inspecionar(token, CHAVE);

        assertThat(inspecao.cabecalhoJson()).contains("\"alg\":\"HS256\"");
        assertThat(inspecao.payloadJson()).contains("\"sub\":\"rafael\"", "\"cargo\":\"admin\"");
        assertThat(inspecao.situacao()).isEqualTo(ServicoToken.Situacao.VALIDO);
    }

    @Test
    void inspecionarDetectaChaveErradaETokenExpirado() {
        String token = ServicoToken.gerarToken("rafael", "admin", CHAVE, Duration.ofMinutes(5));
        Key outra = ServicoToken.chaveDeSegredo("outra-chave-qualquer-com-mais-de-32-bytes");
        String expirado = ServicoToken.gerarToken("rafael", "admin", CHAVE, Duration.ofSeconds(-60));

        assertThat(ServicoToken.inspecionar(token, outra).situacao())
                .isEqualTo(ServicoToken.Situacao.ASSINATURA_INVALIDA);
        assertThat(ServicoToken.inspecionar(expirado, CHAVE).situacao())
                .isEqualTo(ServicoToken.Situacao.EXPIRADO);
    }

    @Test
    void inspecionarRejeitaTextoQueNaoEhJwt() {
        assertThatThrownBy(() -> ServicoToken.inspecionar("abc", CHAVE))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ServicoToken.inspecionar("@@@.e30.x", CHAVE))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("cabeçalho");
    }

    @Test
    void chaveDeSegredoExigeAoMenos256Bits() {
        assertThatThrownBy(() -> ServicoToken.chaveDeSegredo("curta"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("32 bytes");
    }
}

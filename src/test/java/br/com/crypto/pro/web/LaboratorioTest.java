package br.com.crypto.pro.web;

import br.com.crypto.pro.identidade.ServicoToken;
import br.com.crypto.pro.simulacao.ResultadoAtaque;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class LaboratorioTest {

    private static final String SEGREDO = "chave-de-exemplo-com-pelo-menos-256-bits";

    private final Laboratorio lab = new Laboratorio();

    @Test
    void aesCifraComChaveNovaEDecifraDeVolta() {
        Laboratorio.CifraAes cifra = lab.cifrarAes("Reunião às 9h", null);

        assertThat(cifra.cifrado()).isNotEqualTo("Reunião às 9h");
        assertThat(lab.decifrarAes(cifra.cifrado(), cifra.chave(), cifra.iv()).texto()).isEqualTo("Reunião às 9h");
    }

    @Test
    void aesUsaAChaveInformadaEGeraIvNovoACadaVez() {
        String chave = lab.novaChaveAes().chave();

        Laboratorio.CifraAes a = lab.cifrarAes("mesma mensagem", chave);
        Laboratorio.CifraAes b = lab.cifrarAes("mesma mensagem", chave);

        assertThat(a.chave()).isEqualTo(chave).isEqualTo(b.chave());
        assertThat(a.iv()).isNotEqualTo(b.iv());
        assertThat(a.cifrado()).isNotEqualTo(b.cifrado());
    }

    @Test
    void aesRecusaChaveDeTamanhoErradoEDecifraComChaveErrada() {
        String outraChave = lab.novaChaveAes().chave();
        Laboratorio.CifraAes cifra = lab.cifrarAes("segredo", null);

        assertThatThrownBy(() -> lab.cifrarAes("x", "AAAA"))
                .isInstanceOf(RequisicaoInvalida.class).hasMessageContaining("32 bytes");
        assertThatThrownBy(() -> lab.decifrarAes(cifra.cifrado(), outraChave, cifra.iv()))
                .isInstanceOf(RequisicaoInvalida.class).hasMessageContaining("Não foi possível decifrar");
    }

    @Test
    void rsaCifraComChavePublicaEDecifraComAPrivada() {
        Laboratorio.CifraRsa cifra = lab.cifrarRsa("mensagem curta");

        assertThat(cifra.chavePublica()).isEqualTo(lab.chavePublica().chavePublica());
        assertThat(lab.decifrarRsa(cifra.cifrado()).texto()).isEqualTo("mensagem curta");
        assertThatThrownBy(() -> lab.cifrarRsa("x".repeat(191)))
                .isInstanceOf(RequisicaoInvalida.class).hasMessageContaining("190 bytes");
    }

    @Test
    void novoParDeChavesInvalidaCifrasAntigas() {
        Laboratorio.CifraRsa cifra = lab.cifrarRsa("antes da troca");
        String antiga = lab.chavePublica().chavePublica();

        assertThat(lab.novoParDeChaves().chavePublica()).isNotEqualTo(antiga);
        assertThatThrownBy(() -> lab.decifrarRsa(cifra.cifrado())).isInstanceOf(RequisicaoInvalida.class);
    }

    @Test
    void hashesComparamSha256ComPbkdf2EConferenciaAceitaSoASenhaCerta() {
        Laboratorio.Hashes h = lab.hashes("xxcoquinhageladaxx");

        assertThat(h.sha256()).hasSize(64);
        assertThat(h.iteracoes()).isEqualTo(310_000);
        assertThat(lab.conferir("xxcoquinhageladaxx", h.sal(), h.pbkdf2()).confere()).isTrue();
        assertThat(lab.conferir("xxcoquinhagelada", h.sal(), h.pbkdf2()).confere()).isFalse();
    }

    @Test
    void assinaturaValeSoParaAMensagemOriginal() {
        Laboratorio.Assinatura a = lab.assinar("Valor: R$ 48.000,00");

        assertThat(lab.verificar("Valor: R$ 48.000,00", a.assinatura()).valida()).isTrue();
        assertThat(lab.verificar("Valor: R$ 98.000,00", a.assinatura()).valida()).isFalse();
    }

    @Test
    void jwtGeradoAquiEhInspecionadoComOMesmoSegredo() {
        String token = lab.gerarToken("rafael", "admin", SEGREDO, 60).token();

        ServicoToken.InspecaoToken ok = lab.inspecionar(token, SEGREDO);
        ServicoToken.InspecaoToken errado = lab.inspecionar(token, SEGREDO + "-outro");

        assertThat(ok.situacao()).isEqualTo(ServicoToken.Situacao.VALIDO);
        assertThat(ok.payloadJson()).contains("\"cargo\":\"admin\"");
        assertThat(errado.situacao()).isEqualTo(ServicoToken.Situacao.ASSINATURA_INVALIDA);
    }

    @Test
    void jwtRecusaSegredoCurtoTokenMalformadoEValidadeForaDaFaixa() {
        assertThatThrownBy(() -> lab.gerarToken("a", "b", "curto", 60)).isInstanceOf(RequisicaoInvalida.class);
        assertThatThrownBy(() -> lab.gerarToken("a", "b", SEGREDO, 0)).isInstanceOf(RequisicaoInvalida.class);
        assertThatThrownBy(() -> lab.inspecionar("nao-e-jwt", SEGREDO)).isInstanceOf(RequisicaoInvalida.class);
    }

    @Test
    void ataquesQuebramSha256PuroComSenhaComum() {
        Laboratorio.Ataques r = lab.atacar("qwerty123", "sha256");

        assertThat(r.resultados()).extracting(ResultadoAtaque::quebrada).containsExactly(true, false, true);
        assertThat(r.resultados().get(0).senhaEncontrada()).isEqualTo("qwerty123");
    }

    @Test
    void ataquesContraPbkdf2NaoUsamRainbowTableEProjetamForcaBruta() {
        Laboratorio.Ataques r = lab.atacar("Xk9!pq-forte", "pbkdf2");

        assertThat(r.resultados()).extracting(ResultadoAtaque::quebrada).containsExactly(false, false, false);
        assertThat(r.resultados().get(1).estimado()).isTrue();
        assertThat(r.resultados().get(1).tentativas()).isEqualTo(Laboratorio.LIMITE_FORCA_BRUTA_LENTA);
    }

    @Test
    void validaCamposObrigatoriosETamanho() {
        assertThatThrownBy(() -> lab.hashes(" ")).isInstanceOf(RequisicaoInvalida.class).hasMessageContaining("obrigatório");
        assertThatThrownBy(() -> lab.hashes("x".repeat(65))).isInstanceOf(RequisicaoInvalida.class).hasMessageContaining("64");
        assertThatThrownBy(() -> lab.atacar("abc", "md5")).isInstanceOf(RequisicaoInvalida.class);
        assertThatThrownBy(() -> lab.conferir("abc", "não-é-base64", "x")).isInstanceOf(RequisicaoInvalida.class);
    }
}

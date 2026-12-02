package br.com.crypto.pro.simulacao;

import br.com.crypto.pro.hash.ServicoHash;
import br.com.crypto.pro.modelo.Usuario;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class SimulacaoSegurancaTest {

    private static Usuario comSha256(String senha) {
        return new Usuario("teste", ServicoHash.gerarSha256(senha));
    }

    private static Usuario comPbkdf2(String senha) {
        String sal = ServicoHash.gerarSal();
        return new Usuario("teste", ServicoHash.gerarHashComSal(senha, sal), sal);
    }

    @Test
    void dicionarioQuebraSenhaComumContandoTentativas() {
        ResultadoAtaque r = SimulacaoSeguranca.ataqueDicionario(comSha256("qwerty123"), List.of("senha", "123456", "qwerty123"));

        assertThat(r.quebrada()).isTrue();
        assertThat(r.senhaEncontrada()).isEqualTo("qwerty123");
        assertThat(r.tentativas()).isEqualTo(3);
        assertThat(r.estimado()).isFalse();
    }

    @Test
    void dicionarioFalhaQuandoSenhaNaoEstaNaLista() {
        ResultadoAtaque r = SimulacaoSeguranca.ataqueDicionario(comSha256("Xk9!pq"), List.of("senha", "123456"));

        assertThat(r.quebrada()).isFalse();
        assertThat(r.senhaEncontrada()).isNull();
        assertThat(r.tentativas()).isEqualTo(2);
    }

    @Test
    void forcaBrutaQuebraPinComSha256() {
        ResultadoAtaque r = SimulacaoSeguranca.forcaBruta4Digitos(comSha256("0765"), 10_000);

        assertThat(r.quebrada()).isTrue();
        assertThat(r.senhaEncontrada()).isEqualTo("0765");
        assertThat(r.tentativas()).isEqualTo(766);
    }

    @Test
    void forcaBrutaCompletaSemAcharNaoEhEstimativa() {
        ResultadoAtaque r = SimulacaoSeguranca.forcaBruta4Digitos(comSha256("abcdef"), 10_000);

        assertThat(r.quebrada()).isFalse();
        assertThat(r.tentativas()).isEqualTo(10_000);
        assertThat(r.estimado()).isFalse();
    }

    @Test
    void forcaBrutaComLimiteProjetaTempoTotal() {
        ResultadoAtaque r = SimulacaoSeguranca.forcaBruta4Digitos(comPbkdf2("8765"), 2);

        assertThat(r.quebrada()).isFalse();
        assertThat(r.tentativas()).isEqualTo(2);
        assertThat(r.estimado()).isTrue();
        assertThat(r.milissegundos()).isPositive();
    }

    @Test
    void rainbowTableQuebraHashSemSalMasNaoComSal() {
        ResultadoAtaque semSal = SimulacaoSeguranca.rainbowTable(comSha256("senha123"), SimulacaoSeguranca.SENHAS_COMUNS);
        ResultadoAtaque comSal = SimulacaoSeguranca.rainbowTable(comPbkdf2("senha123"), SimulacaoSeguranca.SENHAS_COMUNS);

        assertThat(semSal.quebrada()).isTrue();
        assertThat(semSal.senhaEncontrada()).isEqualTo("senha123");
        assertThat(comSal.quebrada()).isFalse();
    }
}

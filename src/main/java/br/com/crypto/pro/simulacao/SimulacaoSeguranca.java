package br.com.crypto.pro.simulacao;

import br.com.crypto.pro.hash.ServicoHash;
import br.com.crypto.pro.modelo.Usuario;

import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Simulador de Vulnerabilidades e Vetores de Ataque.
 * <p>
 * Os métodos {@code executar*} imprimem no console (demonstração por linha de
 * comando); os demais devolvem um {@link ResultadoAtaque} para o laboratório web.
 * Todos atacam apenas o {@link Usuario} recebido, criado para o teste.
 */
public class SimulacaoSeguranca {

    public static final String DICIONARIO = "Dicionário";
    public static final String FORCA_BRUTA = "Força bruta (4 dígitos)";
    public static final String RAINBOW_TABLE = "Rainbow table";

    /** Senhas mais comuns em vazamentos, usadas pelo dicionário e pela rainbow table. */
    public static final List<String> SENHAS_COMUNS = List.of(
            "123456", "senha", "123456789", "12345678", "qwerty", "12345", "admin",
            "qwerty123", "senha123", "brasil", "abc123", "111111", "iloveyou", "102030", "password");

    private static final int COMBINACOES_4_DIGITOS = 10_000;

    public static ResultadoAtaque ataqueDicionario(Usuario usuario, List<String> dicionario) {
        long inicio = System.nanoTime();
        int tentativas = 0;
        for (String candidato : dicionario) {
            tentativas++;
            if (ServicoHash.autenticar(usuario, candidato)) {
                return new ResultadoAtaque(DICIONARIO, true, candidato, tentativas, desde(inicio), false);
            }
        }
        return new ResultadoAtaque(DICIONARIO, false, null, tentativas, desde(inicio), false);
    }

    /**
     * Testa os PINs de 0000 a 9999. Com hash lento (PBKDF2) testar todos levaria
     * minutos, então o ataque para em {@code limiteTentativas} e projeta o tempo
     * total a partir da média por tentativa.
     */
    public static ResultadoAtaque forcaBruta4Digitos(Usuario usuario, int limiteTentativas) {
        long inicio = System.nanoTime();
        int limite = Math.max(0, Math.min(limiteTentativas, COMBINACOES_4_DIGITOS));
        for (int i = 0; i < limite; i++) {
            String candidato = String.format("%04d", i);
            if (ServicoHash.autenticar(usuario, candidato)) {
                return new ResultadoAtaque(FORCA_BRUTA, true, candidato, i + 1, desde(inicio), false);
            }
        }
        double gasto = desde(inicio);
        if (limite == COMBINACOES_4_DIGITOS) {
            return new ResultadoAtaque(FORCA_BRUTA, false, null, limite, gasto, false);
        }
        double projecao = limite == 0 ? 0 : gasto / limite * COMBINACOES_4_DIGITOS;
        return new ResultadoAtaque(FORCA_BRUTA, false, null, limite, projecao, true);
    }

    /**
     * Pré-calcula o SHA-256 das senhas comuns e procura o hash do usuário na
     * tabela. Com sal, o hash guardado nunca está na tabela.
     */
    public static ResultadoAtaque rainbowTable(Usuario usuario, List<String> senhasComuns) {
        long inicio = System.nanoTime();
        Map<String, String> tabela = montarTabela(senhasComuns);
        String senha = usuario.getSal() == null ? tabela.get(usuario.getHash()) : null;
        return new ResultadoAtaque(RAINBOW_TABLE, senha != null, senha, 1, desde(inicio), false);
    }

    public static void executarAtaqueDicionario(Usuario usuario, List<String> dicionario) {
        System.out.println("\n[INICIANDO ATAQUE DE DICIONÁRIO]");
        imprimir(ataqueDicionario(usuario, dicionario));
    }

    public static void executarForcaBruta4Digitos(Usuario usuario) {
        System.out.println("\n[INICIANDO ATAQUE DE FORÇA BRUTA (4 dígitos)]");
        imprimir(forcaBruta4Digitos(usuario, COMBINACOES_4_DIGITOS));
    }

    public static void executarAtaqueRainbowTable(List<String> hashesVazados, List<String> senhasComuns) {
        System.out.println("\n[INICIANDO ATAQUE POR RAINBOW TABLE]");
        Map<String, String> rainbowTable = montarTabela(senhasComuns);
        for (String hash : hashesVazados) {
            if (rainbowTable.containsKey(hash)) {
                System.out.println("Hash " + hash + " quebrado! Senha: " + rainbowTable.get(hash));
            }
        }
    }

    private static Map<String, String> montarTabela(List<String> senhasComuns) {
        Map<String, String> tabela = new HashMap<>();
        for (String senha : senhasComuns) {
            tabela.put(ServicoHash.gerarSha256(senha), senha);
        }
        return tabela;
    }

    private static double desde(long inicioNanos) {
        return (System.nanoTime() - inicioNanos) / 1_000_000.0;
    }

    private static void imprimir(ResultadoAtaque resultado) {
        System.out.println(resultado.quebrada()
                ? "SENHA ENCONTRADA: " + resultado.senhaEncontrada()
                : "Ataque falhou.");
    }

    public static void main(String[] args) {
        Usuario vitima1 = new Usuario("victor", ServicoHash.gerarSha256("qwerty123"));
        Usuario vitima2 = new Usuario("admin_teste", ServicoHash.gerarSha256("0765"));

        List<String> dicionario = Arrays.asList("senha", "123456", "qwerty123", "admin", "brasil");
        executarAtaqueDicionario(vitima1, dicionario);

        executarForcaBruta4Digitos(vitima2);

        List<String> hashesVazados = Arrays.asList(
            ServicoHash.gerarSha256("admin"),
            ServicoHash.gerarSha256("senha123")
        );
        List<String> senhasComuns = Arrays.asList("admin", "12345", "senha123");
        executarAtaqueRainbowTable(hashesVazados, senhasComuns);
    }
}

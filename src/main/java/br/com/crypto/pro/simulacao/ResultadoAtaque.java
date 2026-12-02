package br.com.crypto.pro.simulacao;

/**
 * Resultado de uma simulação de ataque contra um usuário de teste.
 *
 * @param ataque          nome do ataque (dicionário, força bruta, rainbow table)
 * @param quebrada        se a senha foi descoberta
 * @param senhaEncontrada senha descoberta, ou {@code null}
 * @param tentativas      tentativas realmente executadas
 * @param milissegundos   tempo gasto; quando {@code estimado}, a projeção para o ataque completo
 * @param estimado        {@code true} quando o ataque foi interrompido e o tempo é uma projeção
 */
public record ResultadoAtaque(
        String ataque,
        boolean quebrada,
        String senhaEncontrada,
        int tentativas,
        double milissegundos,
        boolean estimado) {
}

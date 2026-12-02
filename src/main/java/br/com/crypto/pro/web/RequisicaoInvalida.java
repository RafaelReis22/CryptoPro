package br.com.crypto.pro.web;

/**
 * Entrada que o laboratório não aceita. Vira {@code {"erro": "..."}} com o
 * status HTTP informado (400 por padrão).
 */
public class RequisicaoInvalida extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final int status;

    public RequisicaoInvalida(String mensagem) {
        this(400, mensagem);
    }

    public RequisicaoInvalida(int status, String mensagem) {
        super(mensagem);
        this.status = status;
    }

    public int status() {
        return status;
    }
}

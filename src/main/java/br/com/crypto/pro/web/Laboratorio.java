package br.com.crypto.pro.web;

import br.com.crypto.pro.encriptacao.EncriptacaoAssimetrica;
import br.com.crypto.pro.encriptacao.EncriptacaoSimetrica;
import br.com.crypto.pro.hash.ServicoHash;
import br.com.crypto.pro.identidade.AssinaturaDigital;
import br.com.crypto.pro.identidade.ServicoToken;
import br.com.crypto.pro.modelo.Usuario;
import br.com.crypto.pro.simulacao.ResultadoAtaque;
import br.com.crypto.pro.simulacao.SimulacaoSeguranca;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Operações do laboratório web. Valida a entrada e delega para os serviços de
 * criptografia; não conhece HTTP nem JSON.
 * <p>
 * Guarda um par RSA-2048 em memória, usado pelas abas Cifrar (RSA) e
 * Assinatura. A chave privada nunca sai daqui.
 */
public final class Laboratorio {

    static final int MAX_TEXTO = 2_000;
    static final int MAX_SENHA = 64;
    static final int MAX_SEGREDO = 512;
    static final int MAX_TOKEN = 8_192;
    static final int MAX_BYTES_RSA = 190; // RSA-2048 com OAEP-SHA256
    static final int MAX_MINUTOS_TOKEN = 24 * 60;
    /** Com PBKDF2 cada tentativa custa dezenas de ms: a força bruta para aqui e projeta o total. */
    static final int LIMITE_FORCA_BRUTA_LENTA = 20;

    public record ChaveAes(String chave) { }
    public record CifraAes(String chave, String iv, String cifrado) { }
    public record Texto(String texto) { }
    public record CifraRsa(String cifrado, String chavePublica) { }
    public record ChavePublica(String chavePublica) { }
    public record Hashes(String sha256, double sha256Ms, String sal, String pbkdf2, double pbkdf2Ms, int iteracoes) { }
    public record Conferencia(boolean confere) { }
    public record Assinatura(String assinatura, String chavePublica) { }
    public record Verificacao(boolean valida) { }
    public record Token(String token) { }
    public record Ataques(String armazenamento, List<ResultadoAtaque> resultados) { }

    private final AtomicReference<KeyPair> parRsa = new AtomicReference<>(novoPar());

    // ---------- AES ----------

    public ChaveAes novaChaveAes() {
        return new ChaveAes(base64(EncriptacaoSimetrica.gerarChave()));
    }

    /** Cifra com a chave informada (Base64, 32 bytes) ou com uma nova, se vier vazia. */
    public CifraAes cifrarAes(String texto, String chaveBase64) {
        String claro = obrigatorio("texto", texto, MAX_TEXTO);
        byte[] chave = vazio(chaveBase64) ? EncriptacaoSimetrica.gerarChave() : bytes("chave", chaveBase64, 32);
        byte[] iv = EncriptacaoSimetrica.gerarIv();
        return new CifraAes(base64(chave), base64(iv), EncriptacaoSimetrica.encriptar(claro, chave, iv));
    }

    public Texto decifrarAes(String cifrado, String chaveBase64, String ivBase64) {
        String dados = obrigatorio("cifrado", cifrado, MAX_TEXTO * 2);
        byte[] chave = bytes("chave", chaveBase64, 32);
        byte[] iv = bytes("iv", ivBase64, 16);
        try {
            return new Texto(EncriptacaoSimetrica.decriptar(dados, chave, iv));
        } catch (RuntimeException e) {
            throw new RequisicaoInvalida("Não foi possível decifrar: confira a chave, o IV e o texto cifrado.");
        }
    }

    // ---------- RSA ----------

    public ChavePublica novoParDeChaves() {
        parRsa.set(novoPar());
        return chavePublica();
    }

    public ChavePublica chavePublica() {
        return new ChavePublica(base64(parRsa.get().getPublic().getEncoded()));
    }

    public CifraRsa cifrarRsa(String texto) {
        String claro = obrigatorio("texto", texto, MAX_TEXTO);
        if (claro.getBytes(StandardCharsets.UTF_8).length > MAX_BYTES_RSA) {
            throw new RequisicaoInvalida("RSA-2048 cifra até " + MAX_BYTES_RSA + " bytes. Use AES para textos maiores.");
        }
        KeyPair par = parRsa.get();
        return new CifraRsa(EncriptacaoAssimetrica.encriptar(claro, par.getPublic()), base64(par.getPublic().getEncoded()));
    }

    public Texto decifrarRsa(String cifrado) {
        String dados = obrigatorio("cifrado", cifrado, MAX_TEXTO);
        try {
            return new Texto(EncriptacaoAssimetrica.decriptar(dados, parRsa.get().getPrivate()));
        } catch (RuntimeException e) {
            throw new RequisicaoInvalida("Não foi possível decifrar com a chave privada atual.");
        }
    }

    // ---------- hash de senha ----------

    public Hashes hashes(String senha) {
        String valor = obrigatorio("senha", senha, MAX_SENHA);
        long inicio = System.nanoTime();
        String sha256 = ServicoHash.gerarSha256(valor);
        double sha256Ms = ms(inicio);

        String sal = ServicoHash.gerarSal();
        inicio = System.nanoTime();
        String pbkdf2 = ServicoHash.gerarHashComSal(valor, sal);
        return new Hashes(sha256, sha256Ms, sal, pbkdf2, ms(inicio), ServicoHash.ITERACOES_PBKDF2);
    }

    public Conferencia conferir(String senha, String sal, String hash) {
        String valor = obrigatorio("senha", senha, MAX_SENHA);
        bytes("sal", sal, 16);
        String esperado = obrigatorio("hash", hash, 256);
        return new Conferencia(ServicoHash.autenticar(new Usuario("conferencia", esperado, sal), valor));
    }

    // ---------- assinatura ----------

    public Assinatura assinar(String mensagem) {
        String dados = obrigatorio("mensagem", mensagem, MAX_TEXTO);
        KeyPair par = parRsa.get();
        return new Assinatura(AssinaturaDigital.assinar(dados, par.getPrivate()), base64(par.getPublic().getEncoded()));
    }

    public Verificacao verificar(String mensagem, String assinatura) {
        String dados = obrigatorio("mensagem", mensagem, MAX_TEXTO);
        bytes("assinatura", assinatura, 256);
        return new Verificacao(AssinaturaDigital.verificar(dados, assinatura, parRsa.get().getPublic()));
    }

    // ---------- JWT ----------

    public Token gerarToken(String sub, String cargo, String segredo, int minutos) {
        if (minutos < 1 || minutos > MAX_MINUTOS_TOKEN) {
            throw new RequisicaoInvalida("Validade deve ser de 1 a " + MAX_MINUTOS_TOKEN + " minutos.");
        }
        return new Token(ServicoToken.gerarToken(
                obrigatorio("sub", sub, 100),
                obrigatorio("cargo", cargo, 100),
                chave(segredo),
                Duration.ofMinutes(minutos)));
    }

    public ServicoToken.InspecaoToken inspecionar(String token, String segredo) {
        String valor = obrigatorio("token", token, MAX_TOKEN);
        try {
            return ServicoToken.inspecionar(valor, chave(segredo));
        } catch (IllegalArgumentException e) {
            throw new RequisicaoInvalida(e.getMessage());
        }
    }

    // ---------- ataques ----------

    /**
     * Cria um usuário de teste com a senha informada e roda os três ataques.
     *
     * @param armazenamento {@code "sha256"} (hash puro) ou {@code "pbkdf2"} (com sal)
     */
    public Ataques atacar(String senha, String armazenamento) {
        String valor = obrigatorio("senha", senha, MAX_SENHA);
        boolean lento = "pbkdf2".equals(armazenamento);
        if (!lento && !"sha256".equals(armazenamento)) {
            throw new RequisicaoInvalida("Campo 'armazenamento' deve ser 'sha256' ou 'pbkdf2'.");
        }
        Usuario alvo;
        if (lento) {
            String sal = ServicoHash.gerarSal();
            alvo = new Usuario("teste", ServicoHash.gerarHashComSal(valor, sal), sal);
        } else {
            alvo = new Usuario("teste", ServicoHash.gerarSha256(valor));
        }
        return new Ataques(armazenamento, List.of(
                SimulacaoSeguranca.ataqueDicionario(alvo, SimulacaoSeguranca.SENHAS_COMUNS),
                SimulacaoSeguranca.forcaBruta4Digitos(alvo, lento ? LIMITE_FORCA_BRUTA_LENTA : 10_000),
                SimulacaoSeguranca.rainbowTable(alvo, SimulacaoSeguranca.SENHAS_COMUNS)));
    }

    // ---------- validação ----------

    private static java.security.Key chave(String segredo) {
        try {
            return ServicoToken.chaveDeSegredo(obrigatorio("segredo", segredo, MAX_SEGREDO));
        } catch (IllegalArgumentException e) {
            throw new RequisicaoInvalida(e.getMessage());
        }
    }

    static String obrigatorio(String campo, String valor, int maximo) {
        if (vazio(valor)) throw new RequisicaoInvalida("Campo '" + campo + "' é obrigatório.");
        if (valor.length() > maximo) {
            throw new RequisicaoInvalida("Campo '" + campo + "' aceita até " + maximo + " caracteres.");
        }
        return valor;
    }

    private static byte[] bytes(String campo, String base64, int tamanho) {
        obrigatorio(campo, base64, 1_024);
        byte[] decodificado;
        try {
            decodificado = Base64.getDecoder().decode(base64.strip());
        } catch (IllegalArgumentException e) {
            throw new RequisicaoInvalida("Campo '" + campo + "' deve estar em Base64.");
        }
        if (decodificado.length != tamanho) {
            throw new RequisicaoInvalida("Campo '" + campo + "' deve ter " + tamanho + " bytes.");
        }
        return decodificado;
    }

    private static boolean vazio(String valor) {
        return valor == null || valor.isBlank();
    }

    private static String base64(byte[] bytes) {
        return Base64.getEncoder().encodeToString(bytes);
    }

    private static double ms(long inicioNanos) {
        return Math.round((System.nanoTime() - inicioNanos) / 10_000.0) / 100.0;
    }

    private static KeyPair novoPar() {
        try {
            return EncriptacaoAssimetrica.gerarParChaves();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("RSA indisponível nesta JVM.", e);
        }
    }
}

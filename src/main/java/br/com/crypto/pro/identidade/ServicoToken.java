package br.com.crypto.pro.identidade;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.security.WeakKeyException;

import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.time.Duration;
import java.util.Base64;
import java.util.Date;

/**
 * Serviço de gerenciamento de Tokens utilizando o padrão JWT (JSON Web Token).
 */
public class ServicoToken {

    private static final Key CHAVE_SECRETA = Keys.secretKeyFor(SignatureAlgorithm.HS256);
    private static final Duration VALIDADE_PADRAO = Duration.ofHours(1);

    /** Situação de um token conferido com uma chave. */
    public enum Situacao { VALIDO, EXPIRADO, ASSINATURA_INVALIDA }

    /**
     * Partes decodificadas de um token.
     *
     * @param cabecalhoJson JSON do cabeçalho, como veio no token
     * @param payloadJson   JSON do payload, como veio no token
     * @param situacao      resultado da verificação da assinatura e da validade
     */
    public record InspecaoToken(String cabecalhoJson, String payloadJson, Situacao situacao) {
    }

    public static String gerarToken(String usuarioId, String papel) {
        return gerarToken(usuarioId, papel, CHAVE_SECRETA, VALIDADE_PADRAO);
    }

    /** Emite um token HS256 assinado com a chave informada. */
    public static String gerarToken(String usuarioId, String papel, Key chave, Duration validade) {
        Date agora = new Date();
        return Jwts.builder()
                .setSubject(usuarioId)
                .claim("cargo", papel)
                .claim("projeto", "CryptoPro Especialista")
                .setIssuedAt(agora)
                .setExpiration(new Date(agora.getTime() + validade.toMillis()))
                .signWith(chave, SignatureAlgorithm.HS256)
                .compact();
    }

    public static Claims decodificarToken(String token) {
        return Jwts.parserBuilder()
                .setSigningKey(CHAVE_SECRETA)
                .build()
                .parseClaimsJws(token)
                .getBody();
    }

    /**
     * Converte um segredo em texto numa chave HMAC.
     *
     * @throws IllegalArgumentException se o segredo tiver menos de 256 bits (32 bytes)
     */
    public static Key chaveDeSegredo(String segredo) {
        try {
            return Keys.hmacShaKeyFor(segredo.getBytes(StandardCharsets.UTF_8));
        } catch (WeakKeyException e) {
            throw new IllegalArgumentException("A chave precisa ter pelo menos 32 bytes (256 bits).", e);
        }
    }

    /**
     * Decodifica cabeçalho e payload e confere a assinatura com a chave.
     *
     * @throws IllegalArgumentException se o texto não tiver o formato de um JWT
     */
    public static InspecaoToken inspecionar(String token, Key chave) {
        String limpo = token.strip();
        String[] partes = limpo.split("\\.", -1);
        if (partes.length != 3 || partes[0].isEmpty() || partes[1].isEmpty()) {
            throw new IllegalArgumentException("Um JWT tem três partes separadas por ponto.");
        }
        String cabecalho = decodificarParte(partes[0], "cabeçalho");
        String payload = decodificarParte(partes[1], "payload");
        return new InspecaoToken(cabecalho, payload, verificar(limpo, chave));
    }

    private static Situacao verificar(String token, Key chave) {
        try {
            Jwts.parserBuilder().setSigningKey(chave).build().parseClaimsJws(token);
            return Situacao.VALIDO;
        } catch (ExpiredJwtException e) {
            return Situacao.EXPIRADO;
        } catch (JwtException | IllegalArgumentException e) {
            return Situacao.ASSINATURA_INVALIDA;
        }
    }

    private static String decodificarParte(String parte, String nome) {
        try {
            return new String(Base64.getUrlDecoder().decode(parte), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("O " + nome + " não está em Base64URL.", e);
        }
    }

    public static void main(String[] args) {
        String token = gerarToken("usuario_especialista_01", "ADMIN");
        System.out.println("JWT Gerado: " + token);

        Claims claims = decodificarToken(token);
        System.out.println("Usuário (Subject): " + claims.getSubject());
        System.out.println("Cargo: " + claims.get("cargo"));
        System.out.println("Projeto: " + claims.get("projeto"));
    }
}

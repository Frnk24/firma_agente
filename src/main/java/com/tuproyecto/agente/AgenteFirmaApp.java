package com.tuproyecto.agente;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tuproyecto.agente.dto.FirmaRequest;
import com.tuproyecto.agente.dto.FirmaResponse;
import com.tuproyecto.agente.provider.Pkcs11Provider;
import io.javalin.Javalin;

import java.io.ByteArrayOutputStream;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.Certificate;
import java.util.Base64;
import java.util.List;

public class AgenteFirmaApp {

    private static final String DLL_PATH = "C:/Program Files/IDEMIA/IDPlugClassic/DLLs/idplug-pkcs11.dll";

    public static void main(String[] args) {
        Javalin app = Javalin.create(config -> {
            config.http.maxRequestSize = 50 * 1024 * 1024L;
        }).start(9125);

        app.before(ctx -> {
            ctx.header("Access-Control-Allow-Origin", "*");
            ctx.header("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
            ctx.header("Access-Control-Allow-Headers", "Content-Type, X-PIN");
            if ("OPTIONS".equalsIgnoreCase(String.valueOf(ctx.method()))) {
                ctx.status(204).result("");
            }
        });
        app.options("/*", ctx -> ctx.status(204));

        System.out.println("Agente IDEMIA (Modo Atómico) iniciado en 9125");

        ObjectMapper objectMapper = new ObjectMapper();

        app.post("/firmar", ctx -> {
            Pkcs11Provider provider = new Pkcs11Provider(DLL_PATH);
            try {
                FirmaRequest request = objectMapper.readValue(ctx.body(), FirmaRequest.class);
                String pin = ctx.header("X-PIN");
                String datosEnBase64 = request.getDatosBase64();

                if (pin == null || datosEnBase64 == null) {
                    ctx.status(400).result("Datos incompletos");
                    return;
                }

                // 1. Conectar Directo al Slot 1
                System.out.println("Conectando al Slot 1...");
                provider.login(pin.toCharArray(), 1);

                // 2. Buscar Certificado FIRMA
                List<String> aliases = provider.getAliases();
                String aliasFirma = null;

                for (String alias : aliases) {
                    String upper = alias.toUpperCase();
                    if (upper.contains("ROOT") || upper.contains("RENIEC") || upper.contains("CA CLASS")) continue;
                    if (upper.contains("AUT ") || upper.contains("(AUT)")) continue;
                    if (upper.contains("CIF ") || upper.contains("(CIF)")) continue;

                    aliasFirma = alias;
                    System.out.println("Certificado seleccionado: " + aliasFirma);
                    break;
                }

                if (aliasFirma == null) throw new RuntimeException("No se encontró certificado de FIRMA.");

                PrivateKey privateKey = provider.getPrivateKey(aliasFirma);
                Certificate[] chain = provider.getCertificateChain(aliasFirma);
                byte[] datosParaFirmar = Base64.getDecoder().decode(datosEnBase64);

                // ---------------------------------------------------------------------
                // 5. FIRMA ATÓMICA (NONEwithRSA + DigestInfo Manual)
                // ---------------------------------------------------------------------
                System.out.println("Calculando Hash y preparando estructura DigestInfo...");

                // A) Calcular Hash SHA-256 en memoria (Java)
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                byte[] hash = md.digest(datosParaFirmar);

                // B) Crear cabecera DigestInfo (Estándar PKCS#1)
                // Esta secuencia de bytes dice: "Hola, soy un hash SHA-256"
                byte[] sha256Prefix = new byte[] {
                        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, (byte)0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
                };

                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                baos.write(sha256Prefix);
                baos.write(hash);
                byte[] datosPreFirmados = baos.toByteArray();

                System.out.println("Enviando bloque atómico a la tarjeta (NONEwithRSA)...");

                // C) Firmar usando NONEwithRSA
                // Esto envía los bytes directos al chip en una sola operación.
                // Al usar el provider con AuthProvider configurado, la sesión se mantiene.
                Signature signature = Signature.getInstance("NONEwithRSA", provider.getPkcs11Provider());
                signature.initSign(privateKey);
                signature.update(datosPreFirmados);
                byte[] firmaBytes = signature.sign();

                System.out.println("¡Firma generada con éxito!");
                // ---------------------------------------------------------------------

                FirmaResponse response = new FirmaResponse();
                response.setFirmaBase64(Base64.getEncoder().encodeToString(firmaBytes));
                response.setCertificadoBase64(Base64.getEncoder().encodeToString(chain[0].getEncoded()));

                ctx.status(200).json(response);

            } catch (Exception e) {
                e.printStackTrace();
                ctx.status(500).result("Error: " + e.getMessage());
            } finally {
                provider.logout();
            }
        });
    }
}
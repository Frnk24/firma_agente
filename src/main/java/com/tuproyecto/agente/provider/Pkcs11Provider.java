package com.tuproyecto.agente.provider;

import javax.security.auth.callback.Callback;
import javax.security.auth.callback.CallbackHandler;
import javax.security.auth.callback.PasswordCallback;
import java.io.File;
import java.io.FileWriter;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.cert.Certificate;
import java.util.Collections;
import java.util.List;

public class Pkcs11Provider implements SignatureProvider {
    private KeyStore keyStore;
    private Provider pkcs11Provider;
    private final String libraryPath;
    private char[] cachedPassword;

    public Pkcs11Provider(String libraryPath) {
        this.libraryPath = libraryPath;
    }

    @Override
    public void login(char[] password, int slotIndex) throws Exception {
        System.out.println("DEBUG: Configurando Provider en Slot " + slotIndex + "...");
        this.cachedPassword = password;
        File configFile = null;

        try {
            // Limpieza profunda
            if (Security.getProvider("SunPKCS11") != null) Security.removeProvider("SunPKCS11");
            if (this.pkcs11Provider != null) Security.removeProvider(this.pkcs11Provider.getName());

            configFile = File.createTempFile("pkcs11-slot" + slotIndex + "-", ".cfg");
            String configData = "name = DNIe\n" +
                    "library = \"" + libraryPath + "\"\n" +
                    "slotListIndex = " + slotIndex + "\n" +
                    "attributes = compatibility"; // Truco para compatibilidad

            try (FileWriter writer = new FileWriter(configFile, StandardCharsets.UTF_8)) {
                writer.write(configData);
            }

            String className = "sun.security.pkcs11.SunPKCS11";
            Class<?> pkcs11Class = Class.forName(className);
            java.lang.reflect.Constructor<?> constructor = pkcs11Class.getConstructor();
            Provider p = (Provider) constructor.newInstance();
            this.pkcs11Provider = p.configure(configFile.getAbsolutePath());
            Security.addProvider(this.pkcs11Provider);

            // --- CONFIGURACIÓN PARA "ALWAYS AUTHENTICATE" ---
            if (this.pkcs11Provider instanceof AuthProvider) {
                AuthProvider auth = (AuthProvider) this.pkcs11Provider;

                // Este Handler estará vivo durante toda la operación de firma
                auth.setCallbackHandler(callbacks -> {
                    for (Callback c : callbacks) {
                        if (c instanceof PasswordCallback) {
                            System.out.println("DEBUG: ¡La tarjeta pidió el PIN de nuevo! Entregando...");
                            ((PasswordCallback) c).setPassword(this.cachedPassword);
                        }
                    }
                });

                // Hacemos el login inicial
                auth.login(null, null);
                System.out.println("DEBUG: Login inicial OK.");
            }

            // Cargar KeyStore
            this.keyStore = KeyStore.getInstance("PKCS11", this.pkcs11Provider);
            this.keyStore.load(null, null);

        } catch (Exception e) {
            if (configFile != null) configFile.delete();
            throw new RuntimeException(e.getMessage());
        }
        if (configFile != null) configFile.deleteOnExit();
    }

    @Override
    public void login(char[] password) throws Exception { login(password, 0); }

    @Override
    public void logout() {
        this.keyStore = null;
        if (this.pkcs11Provider != null) {
            try {
                if (this.pkcs11Provider instanceof AuthProvider) ((AuthProvider) this.pkcs11Provider).logout();
            } catch (Exception e) {}
            Security.removeProvider(this.pkcs11Provider.getName());
            this.pkcs11Provider = null;
        }
        System.out.println("DEBUG: Logout completo.");
    }

    @Override
    public List<String> getAliases() throws Exception {
        return Collections.list(keyStore.aliases());
    }

    @Override
    public PrivateKey getPrivateKey(String alias) throws Exception {
        return (PrivateKey) keyStore.getKey(alias, null);
    }

    @Override
    public Certificate[] getCertificateChain(String alias) throws Exception {
        Certificate[] chain = keyStore.getCertificateChain(alias);
        if (chain == null) {
            Certificate cert = keyStore.getCertificate(alias);
            if (cert != null) return new Certificate[]{cert};
        }
        return chain;
    }

    public Provider getPkcs11Provider() { return this.pkcs11Provider; }
}
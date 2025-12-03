package com.tuproyecto.agente.provider;

import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.util.List;

public interface SignatureProvider {
    void login(char[] password) throws Exception;
    void login(char[] password, int slotIndex) throws Exception;
    void logout();
    List<String> getAliases() throws Exception;
    PrivateKey getPrivateKey(String alias) throws Exception;
    Certificate[] getCertificateChain(String alias) throws Exception;
}

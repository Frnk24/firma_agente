package com.tuproyecto.agente.dto;

public class FirmaResponse {
    private String firmaBase64;
    private String certificadoBase64;

    public String getFirmaBase64() { return firmaBase64; }
    public void setFirmaBase64(String firmaBase64) { this.firmaBase64 = firmaBase64; }
    public String getCertificadoBase64() { return certificadoBase64; }
    public void setCertificadoBase64(String certificadoBase64) { this.certificadoBase64 = certificadoBase64; }
}
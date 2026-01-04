# Agente de Firma Digital Local (Middleware) 💳

### 📋 Descripción
Servicio local desarrollado en **Java (Javalin)** que actúa como puente (bridge) entre el navegador web y la lectora de tarjetas inteligentes. Permite que la aplicación web acceda a los certificados digitales del DNIe de forma segura para firmar documentos.

### 🔗 Vinculación
*   **Parte del sistema:** Sistema de Firma Digital RENIEC.
*   **Backend Principal:** https://github.com/Frnk24/firma_back.git

### 🚀 Tecnologías
*   **Framework:** Javalin (Lightweight Web Framework).
*   **Seguridad:** Gestión de Keystores y Smart Cards (PKCS#11).
*   **Protocolo:** Comunicación vía localhost para evitar bloqueos de seguridad del navegador (CORS).

### 🛠️ Uso
Este agente debe ejecutarse en la máquina cliente (PC del usuario) para detectar la lectora de DNIe conectada por USB.

---
**Author:** Luis Quiquia

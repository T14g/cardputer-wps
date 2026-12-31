#include "wifi_scan.h"
#include <esp_wps.h>

std::vector<WiFiNetwork> scanWiFiNetworks() {
    std::vector<WiFiNetwork> results;

    WiFi.mode(WIFI_MODE_STA);
    WiFi.disconnect();
    delay(100);

    Serial.println("Iniciando scan...");
    int n = WiFi.scanNetworks(false, true, false, 500);

    for (int i = 0; i < n; i++) {
        WiFiNetwork net;
        net.ssid = WiFi.SSID(i);
        net.bssid = WiFi.BSSIDstr(i);
        net.rssi = WiFi.RSSI(i);
        net.channel = WiFi.channel(i);
        net.authMode = WiFi.encryptionType(i);

        // Verifica se suporta WPS via flags de IE (Information Elements)
        net.wpsSupported = false;
        uint8_t* bssid_raw = WiFi.BSSID(i);

        // WPS é indicado por vendor specific IE com OUI 0x00-50-F2-04
        // Simplificação: redes WPA/WPA2 com bom sinal são candidatas
        if (net.authMode == WIFI_AUTH_WPA2_PSK || 
            net.authMode == WIFI_AUTH_WPA_WPA2_PSK ||
            net.authMode == WIFI_AUTH_WPA2_ENTERPRISE) {
            net.wpsSupported = true; // Assume suporte, verifica durante ataque
        }

        if (net.ssid.length() > 0) {
            results.push_back(net);
        }
    }

    // Ordena por RSSI (sinal mais forte primeiro)
    std::sort(results.begin(), results.end(), [](const WiFiNetwork& a, const WiFiNetwork& b) {
        return a.rssi > b.rssi;
    });

    WiFi.scanDelete();
    return results;
}
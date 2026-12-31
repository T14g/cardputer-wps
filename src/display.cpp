#include "display.h"
#include <M5Cardputer.h>

void initDisplay() {
    M5Cardputer.Display.setRotation(0);
    M5Cardputer.Display.setTextSize(1);
    M5Cardputer.Display.setTextColor(TFT_WHITE, TFT_BLACK);
}

void displayScanningScreen() {
    M5Cardputer.Display.fillScreen(TFT_BLACK);
    M5Cardputer.Display.setCursor(10, 10);
    M5Cardputer.Display.setTextSize(2);
    M5Cardputer.Display.println("WPS Pentest");
    M5Cardputer.Display.setTextSize(1);
    M5Cardputer.Display.setCursor(10, 40);
    M5Cardputer.Display.println("Escaneando redes...");
    M5Cardputer.Display.setCursor(10, 60);
    M5Cardputer.Display.println("Aguarde...");
}

void displayNetworkList(const std::vector<WiFiNetwork>& networks, int selected, int offset) {
    M5Cardputer.Display.fillScreen(TFT_BLACK);

    // Cabeçalho
    M5Cardputer.Display.setCursor(0, 0);
    M5Cardputer.Display.setTextSize(1);
    M5Cardputer.Display.setTextColor(TFT_CYAN, TFT_BLACK);
    M5Cardputer.Display.println("[S]can  [^v]Nav  [ENT]Atk");
    M5Cardputer.Display.println("-----------------------------");

    int y = 20;
    int maxVisible = 5;

    for (int i = offset; i < min((int)networks.size(), offset + maxVisible); i++) {
        if (i == selected) {
            M5Cardputer.Display.setTextColor(TFT_BLACK, TFT_GREEN);
        } else {
            M5Cardputer.Display.setTextColor(TFT_WHITE, TFT_BLACK);
        }

        M5Cardputer.Display.setCursor(0, y);

        // Indicador WPS
        String wpsIcon = networks[i].wpsSupported ? "[WPS]" : "[   ]";

        // RSSI em barras
        int bars = map(networks[i].rssi, -90, -30, 1, 5);
        String signalBar = "";
        for (int b = 0; b < bars; b++) signalBar += "|";

        // Trunca SSID longo
        String ssid = networks[i].ssid;
        if (ssid.length() > 18) ssid = ssid.substring(0, 17) + "~";

        M5Cardputer.Display.printf("%s %s %s\n", wpsIcon.c_str(), signalBar.c_str(), ssid.c_str());

        y += 12;
    }

    // Rodapé
    M5Cardputer.Display.setTextColor(TFT_DARKGREY, TFT_BLACK);
    M5Cardputer.Display.setCursor(0, M5Cardputer.Display.height() - 12);
    M5Cardputer.Display.printf("%d redes | Sel: %d", networks.size(), selected + 1);
}

void displayAttackingScreen(const String& ssid) {
    M5Cardputer.Display.fillScreen(TFT_BLACK);
    M5Cardputer.Display.setCursor(10, 10);
    M5Cardputer.Display.setTextSize(2);
    M5Cardputer.Display.setTextColor(TFT_RED, TFT_BLACK);
    M5Cardputer.Display.println("ATACANDO");
    M5Cardputer.Display.setTextSize(1);
    M5Cardputer.Display.setTextColor(TFT_WHITE, TFT_BLACK);
    M5Cardputer.Display.setCursor(10, 40);
    M5Cardputer.Display.printf("Alvo: %s\n", ssid.c_str());
    M5Cardputer.Display.setCursor(10, 60);
    M5Cardputer.Display.println("Enviando EAP messages...");
    M5Cardputer.Display.setCursor(10, 80);
    M5Cardputer.Display.println("Testando PINs...");
}

void displayResultScreen(bool success, const String& ssid, const String& password) {
    M5Cardputer.Display.fillScreen(TFT_BLACK);

    if (success) {
        M5Cardputer.Display.setTextColor(TFT_GREEN, TFT_BLACK);
        M5Cardputer.Display.setCursor(10, 10);
        M5Cardputer.Display.setTextSize(2);
        M5Cardputer.Display.println("SUCESSO!");

        M5Cardputer.Display.setTextSize(1);
        M5Cardputer.Display.setTextColor(TFT_WHITE, TFT_BLACK);
        M5Cardputer.Display.setCursor(10, 45);
        M5Cardputer.Display.printf("SSID: %s\n", ssid.c_str());
        M5Cardputer.Display.setCursor(10, 65);
        M5Cardputer.Display.printf("SENHA: %s\n", password.c_str());
    } else {
        M5Cardputer.Display.setTextColor(TFT_RED, TFT_BLACK);
        M5Cardputer.Display.setCursor(10, 10);
        M5Cardputer.Display.setTextSize(2);
        M5Cardputer.Display.println("FALHA");

        M5Cardputer.Display.setTextSize(1);
        M5Cardputer.Display.setTextColor(TFT_WHITE, TFT_BLACK);
        M5Cardputer.Display.setCursor(10, 45);
        M5Cardputer.Display.printf("SSID: %s\n", ssid.c_str());
        M5Cardputer.Display.setCursor(10, 65);
        M5Cardputer.Display.println("Nao foi possivel recuperar");
    }

    M5Cardputer.Display.setTextColor(TFT_YELLOW, TFT_BLACK);
    M5Cardputer.Display.setCursor(10, M5Cardputer.Display.height() - 20);
    M5Cardputer.Display.println("[ENTER] Voltar");
}

void displayLockedScreen(const String& ssid) {
    M5Cardputer.Display.fillScreen(TFT_BLACK);
    M5Cardputer.Display.setTextColor(TFT_ORANGE, TFT_BLACK);
    M5Cardputer.Display.setCursor(10, 10);
    M5Cardputer.Display.setTextSize(2);
    M5Cardputer.Display.println("WPS LOCKED");

    M5Cardputer.Display.setTextSize(1);
    M5Cardputer.Display.setTextColor(TFT_WHITE, TFT_BLACK);
    M5Cardputer.Display.setCursor(10, 45);
    M5Cardputer.Display.printf("SSID: %s\n", ssid.c_str());
    M5Cardputer.Display.setCursor(10, 65);
    M5Cardputer.Display.println("AP bloqueou WPS");
    M5Cardputer.Display.setCursor(10, 80);
    M5Cardputer.Display.println("Tente novamente mais tarde");

    M5Cardputer.Display.setTextColor(TFT_YELLOW, TFT_BLACK);
    M5Cardputer.Display.setCursor(10, M5Cardputer.Display.height() - 20);
    M5Cardputer.Display.println("[ENTER] Voltar a lista");
}
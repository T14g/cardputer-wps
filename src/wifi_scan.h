#ifndef WIFI_SCAN_H
#define WIFI_SCAN_H

#include <Arduino.h>
#include <WiFi.h>
#include <vector>

struct WiFiNetwork {
    String ssid;
    String bssid;
    int rssi;
    uint8_t channel;
    bool wpsSupported;
    wifi_auth_mode_t authMode;
};

std::vector<WiFiNetwork> scanWiFiNetworks();
bool checkWPSSupport(const String& bssid);

#endif
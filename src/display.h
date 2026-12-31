#ifndef DISPLAY_H
#define DISPLAY_H

#include <Arduino.h>
#include <vector>
#include "wifi_scan.h"

void initDisplay();
void displayScanningScreen();
void displayNetworkList(const std::vector<WiFiNetwork>& networks, int selected, int offset);
void displayAttackingScreen(const String& ssid);
void displayResultScreen(bool success, const String& ssid, const String& password);
void displayLockedScreen(const String& ssid);

#endif
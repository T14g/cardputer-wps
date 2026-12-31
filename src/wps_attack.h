#ifndef WPS_ATTACK_H
#define WPS_ATTACK_H

#include <Arduino.h>
#include <WiFi.h>
#include "wifi_scan.h"

struct AttackStatus {
    bool completed;
    bool success;
    bool locked;
    String ssid;
    String password;
};

void startWPSAttack(const WiFiNetwork& network);
AttackStatus checkAttackStatus();
void stopWPSAttack();

// Funções EAP
bool sendEAPOLStart();
bool sendEAPResponseIdentity();
bool processM1Message(uint8_t* pke);
bool processM2Message(uint8_t* pkr);
bool processM3Message(uint8_t* e_hash1, uint8_t* e_hash2);
bool sendM4Message(uint8_t* r_hash1, uint8_t* r_hash2, uint8_t* r_s1);
bool processM5Message(uint8_t* e_s1);
bool sendM6Message(uint8_t* r_s2);
bool processM7Message(String& password);

#endif
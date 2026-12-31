// eap.h
#ifndef EAP_H
#define EAP_H

#include <Arduino.h>
#include <mbedtls/sha256.h>
#include <mbedtls/aes.h>

// Estruturas EAP-WPS conforme o PDF
struct EAP_M1 {
    uint8_t version;
    uint8_t type;
    uint8_t pke[192]; // Diffie-Hellman public key (192 bytes para curva P-256)
};

struct EAP_M2 {
    uint8_t version;
    uint8_t type;
    uint8_t pkr[192];
};

struct EAP_M3 {
    uint8_t version;
    uint8_t type;
    uint8_t e_hash1[32]; // HMAC-SHA-256
    uint8_t e_hash2[32];
};

struct EAP_M4 {
    uint8_t version;
    uint8_t type;
    uint8_t r_hash1[32];
    uint8_t r_hash2[32];
    uint8_t r_s1_encrypted[16]; // AES-128-CBC encrypted
};

struct EAP_M5 {
    uint8_t version;
    uint8_t type;
    uint8_t e_s1_encrypted[16];
};

struct EAP_M6 {
    uint8_t version;
    uint8_t type;
    uint8_t r_s2_encrypted[16];
};

struct EAP_M7 {
    uint8_t version;
    uint8_t type;
    uint8_t e_s2_encrypted[16];
    uint8_t wpa_psk_encrypted[32];
};

// Funções de derivação de chaves
void deriveKDK(const uint8_t* pin, const uint8_t* pke, const uint8_t* pkr, uint8_t* kdk);
void deriveAuthKey(const uint8_t* kdk, const uint8_t* psk1, const uint8_t* psk2, uint8_t* authKey);
void deriveKeyWrapKey(const uint8_t* kdk, uint8_t* kwk);
void computeEHash1(const uint8_t* e_s1, const uint8_t* psk1, const uint8_t* pke, 
                   const uint8_t* pkr, const uint8_t* authKey, uint8_t* e_hash1);
void computeEHash2(const uint8_t* e_s2, const uint8_t* psk2, const uint8_t* pke,
                   const uint8_t* pkr, const uint8_t* authKey, uint8_t* e_hash2);

// Função de checksum do PIN (último dígito)
uint8_t calculatePINChecksum(const uint8_t* pin);

#endif
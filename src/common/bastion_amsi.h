/*
 * Bastion Endpoint Security - AMSI provider <-> agent protocol.
 *
 * BastionAmsi.dll runs inside every process that uses AMSI (PowerShell,
 * script hosts, Office VBA, .NET). For each scan it connects to the agent's
 * AMSI pipe, sends one request message and reads one reply message. The pipe
 * accepts any local process, so the agent treats every request as untrusted
 * input and identifies the caller with GetNamedPipeClientProcessId.
 */
#pragma once

#include <stdint.h>

#define BST_AMSI_PIPE_NAME      L"\\\\.\\pipe\\BastionAgent.Amsi"
#define BST_AMSI_MAGIC          0x534D4142u /* 'BAMS' */
#define BST_AMSI_VERSION        1u
#define BST_AMSI_MAX_CONTENT    (1024u * 1024u) /* larger content is scanned in its first 1 MB */
#define BST_AMSI_MAX_NAME_BYTES 2048u

/* {5B3E2A9C-7D41-4F2E-9C3A-6E8B1D0F4A27} */
#define BST_AMSI_CLSID_STRING   L"{5B3E2A9C-7D41-4F2E-9C3A-6E8B1D0F4A27}"

#pragma pack(push, 4)

/* Followed by AppName (UTF-16), ContentName (UTF-16), Content (raw bytes). */
typedef struct _BST_AMSI_REQUEST {
    uint32_t Magic;
    uint32_t Version;
    uint32_t AppNameBytes;
    uint32_t ContentNameBytes;
    uint32_t ContentBytes;      /* bytes that follow */
    uint32_t ContentTotal;      /* full content size (may be larger) */
    uint64_t Session;
} BST_AMSI_REQUEST;

#define BST_AMSI_VERDICT_CLEAN    0u
#define BST_AMSI_VERDICT_DETECTED 1u

typedef struct _BST_AMSI_REPLY {
    uint32_t Magic;
    uint32_t Verdict;           /* BST_AMSI_VERDICT_* */
} BST_AMSI_REPLY;

#pragma pack(pop)

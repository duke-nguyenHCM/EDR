/* Bastion Endpoint Security - product version (single source of truth). */
#pragma once

#define BST_VERSION_MAJOR 1
#define BST_VERSION_MINOR 0
#define BST_VERSION_PATCH 0
#ifndef BST_VERSION_BUILD
#define BST_VERSION_BUILD 0  /* overridden by the build (CI run number) */
#endif

#define BST_STRINGIFY2(x) #x
#define BST_STRINGIFY(x) BST_STRINGIFY2(x)

#define BST_VERSION_STRING                                                     \
    BST_STRINGIFY(BST_VERSION_MAJOR) "." BST_STRINGIFY(BST_VERSION_MINOR) "."  \
    BST_STRINGIFY(BST_VERSION_PATCH) "." BST_STRINGIFY(BST_VERSION_BUILD)

#define BST_PRODUCT_NAME      "Bastion Endpoint Security"
#define BST_COMPANY_NAME      "Bastion Security"
#define BST_COPYRIGHT         "Copyright (C) 2026 Bastion Security"

#ifndef YONE_CAPABILITY_CONTRACT_H
#define YONE_CAPABILITY_CONTRACT_H

#include "contract_json.h"

#ifndef YONE_CONTRACT_PACKAGE_VERSION
#define YONE_CONTRACT_PACKAGE_VERSION "0.2.0"
#endif

typedef struct {
    int checks;
    int failures;
    int verbose;
    char first_failure[256];
} CapStats;

void capability_reset(CapStats *stats, int verbose);
void capability_validate(const Json *root, CapStats *stats);

#endif

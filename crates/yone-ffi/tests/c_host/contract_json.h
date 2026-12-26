#ifndef YONE_CONTRACT_JSON_H
#define YONE_CONTRACT_JSON_H

#include <stddef.h>

typedef enum {
    JSON_NULL,
    JSON_BOOL,
    JSON_INTEGER,
    JSON_NUMBER,
    JSON_STRING,
    JSON_ARRAY,
    JSON_OBJECT
} JsonType;

typedef struct Json {
    JsonType type;
    int boolean;
    long long integer;
    char *string;
    struct Json **items;
    char **keys;
    struct Json **values;
    size_t count;
} Json;

/* Parses one complete JSON text; returns NULL on syntax or allocation failure. */
Json *json_parse(const char *text);
void json_free(Json *value);
/* Resolves a dot-separated path for object members and numeric array indexes. */
const Json *json_get(const Json *root, const char *path);

#endif

#include "contract_json.h"

#include <ctype.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *text;
    size_t len;
    size_t pos;
} Parser;

static Json *parse_value(Parser *p);

static Json *new_value(JsonType type) {
    Json *value = calloc(1, sizeof(*value));
    if (value != NULL) value->type = type;
    return value;
}

static void skip_ws(Parser *p) {
    while (p->pos < p->len) {
        char c = p->text[p->pos];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') p->pos++;
        else break;
    }
}

static int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int append_utf8(char *out, size_t *used, unsigned int codepoint) {
    if (codepoint <= 0x7fU) {
        out[(*used)++] = (char)codepoint;
    } else if (codepoint <= 0x7ffU) {
        out[(*used)++] = (char)(0xc0U | (codepoint >> 6));
        out[(*used)++] = (char)(0x80U | (codepoint & 0x3fU));
    } else {
        out[(*used)++] = (char)(0xe0U | (codepoint >> 12));
        out[(*used)++] = (char)(0x80U | ((codepoint >> 6) & 0x3fU));
        out[(*used)++] = (char)(0x80U | (codepoint & 0x3fU));
    }
    return 1;
}

static Json *parse_string(Parser *p) {
    char *buffer;
    size_t used = 0;
    Json *value;
    if (p->pos >= p->len || p->text[p->pos] != '"') return NULL;
    p->pos++;
    buffer = malloc(p->len - p->pos + 1);
    if (buffer == NULL) return NULL;
    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->text[p->pos++];
        if (c == '"') {
            value = new_value(JSON_STRING);
            if (value == NULL) { free(buffer); return NULL; }
            buffer[used] = '\0';
            value->string = buffer;
            return value;
        }
        if (c < 0x20U) { free(buffer); return NULL; }
        if (c == '\\') {
            char escape;
            if (p->pos >= p->len) { free(buffer); return NULL; }
            escape = p->text[p->pos++];
            switch (escape) {
                case '"': buffer[used++] = '"'; break;
                case '\\': buffer[used++] = '\\'; break;
                case '/': buffer[used++] = '/'; break;
                case 'b': buffer[used++] = '\b'; break;
                case 'f': buffer[used++] = '\f'; break;
                case 'n': buffer[used++] = '\n'; break;
                case 'r': buffer[used++] = '\r'; break;
                case 't': buffer[used++] = '\t'; break;
                case 'u': {
                    unsigned int codepoint = 0;
                    int i;
                    if (p->pos + 4 > p->len) { free(buffer); return NULL; }
                    for (i = 0; i < 4; i++) {
                        int digit = hex_value(p->text[p->pos + (size_t)i]);
                        if (digit < 0) { free(buffer); return NULL; }
                        codepoint = (codepoint << 4) | (unsigned int)digit;
                    }
                    p->pos += 4;
                    append_utf8(buffer, &used, codepoint);
                    break;
                }
                default: free(buffer); return NULL;
            }
        } else {
            buffer[used++] = (char)c;
        }
    }
    free(buffer);
    return NULL;
}

static Json *parse_number(Parser *p) {
    size_t start = p->pos;
    int negative = 0;
    int integral = 1;
    long long magnitude = 0;
    Json *value;
    if (p->pos < p->len && p->text[p->pos] == '-') {
        negative = 1;
        p->pos++;
    }
    if (p->pos >= p->len || !isdigit((unsigned char)p->text[p->pos])) return NULL;
    if (p->text[p->pos] == '0') {
        p->pos++;
    } else {
        while (p->pos < p->len && isdigit((unsigned char)p->text[p->pos])) {
            int digit = p->text[p->pos] - '0';
            if (magnitude > (LLONG_MAX - digit) / 10) integral = 0;
            else magnitude = magnitude * 10 + digit;
            p->pos++;
        }
    }
    if (p->pos < p->len && p->text[p->pos] == '.') {
        integral = 0;
        p->pos++;
        if (p->pos >= p->len || !isdigit((unsigned char)p->text[p->pos])) return NULL;
        while (p->pos < p->len && isdigit((unsigned char)p->text[p->pos])) p->pos++;
    }
    if (p->pos < p->len && (p->text[p->pos] == 'e' || p->text[p->pos] == 'E')) {
        integral = 0;
        p->pos++;
        if (p->pos < p->len && (p->text[p->pos] == '+' || p->text[p->pos] == '-')) p->pos++;
        if (p->pos >= p->len || !isdigit((unsigned char)p->text[p->pos])) return NULL;
        while (p->pos < p->len && isdigit((unsigned char)p->text[p->pos])) p->pos++;
    }
    if (p->pos == start) return NULL;
    value = new_value(integral ? JSON_INTEGER : JSON_NUMBER);
    if (value != NULL && integral) value->integer = negative ? -magnitude : magnitude;
    return value;
}

static Json *parse_array(Parser *p) {
    Json *array = new_value(JSON_ARRAY);
    if (array == NULL) return NULL;
    p->pos++;
    skip_ws(p);
    if (p->pos < p->len && p->text[p->pos] == ']') { p->pos++; return array; }
    for (;;) {
        Json *item;
        Json **items;
        skip_ws(p);
        item = parse_value(p);
        if (item == NULL) { json_free(array); return NULL; }
        items = realloc(array->items, (array->count + 1) * sizeof(*items));
        if (items == NULL) { json_free(item); json_free(array); return NULL; }
        array->items = items;
        array->items[array->count++] = item;
        skip_ws(p);
        if (p->pos < p->len && p->text[p->pos] == ',') { p->pos++; continue; }
        if (p->pos < p->len && p->text[p->pos] == ']') { p->pos++; return array; }
        json_free(array);
        return NULL;
    }
}

static Json *parse_object(Parser *p) {
    Json *object = new_value(JSON_OBJECT);
    if (object == NULL) return NULL;
    p->pos++;
    skip_ws(p);
    if (p->pos < p->len && p->text[p->pos] == '}') { p->pos++; return object; }
    for (;;) {
        Json *key;
        Json *value;
        char **keys;
        Json **values;
        skip_ws(p);
        key = parse_string(p);
        if (key == NULL) { json_free(object); return NULL; }
        skip_ws(p);
        if (p->pos >= p->len || p->text[p->pos] != ':') { json_free(key); json_free(object); return NULL; }
        p->pos++;
        skip_ws(p);
        value = parse_value(p);
        if (value == NULL) { json_free(key); json_free(object); return NULL; }
        keys = realloc(object->keys, (object->count + 1) * sizeof(*keys));
        if (keys == NULL) { json_free(key); json_free(value); json_free(object); return NULL; }
        object->keys = keys;
        values = realloc(object->values, (object->count + 1) * sizeof(*values));
        if (values == NULL) { json_free(key); json_free(value); json_free(object); return NULL; }
        object->values = values;
        object->keys[object->count] = key->string;
        key->string = NULL;
        json_free(key);
        object->values[object->count] = value;
        object->count++;
        skip_ws(p);
        if (p->pos < p->len && p->text[p->pos] == ',') { p->pos++; continue; }
        if (p->pos < p->len && p->text[p->pos] == '}') { p->pos++; return object; }
        json_free(object);
        return NULL;
    }
}

static Json *parse_value(Parser *p) {
    skip_ws(p);
    if (p->pos >= p->len) return NULL;
    switch (p->text[p->pos]) {
        case '{': return parse_object(p);
        case '[': return parse_array(p);
        case '"': return parse_string(p);
        case 't':
            if (p->len - p->pos >= 4 && memcmp(p->text + p->pos, "true", 4) == 0) {
                Json *value = new_value(JSON_BOOL);
                if (value != NULL) value->boolean = 1;
                p->pos += 4;
                return value;
            }
            return NULL;
        case 'f':
            if (p->len - p->pos >= 5 && memcmp(p->text + p->pos, "false", 5) == 0) {
                Json *value = new_value(JSON_BOOL);
                if (value != NULL) value->boolean = 0;
                p->pos += 5;
                return value;
            }
            return NULL;
        case 'n':
            if (p->len - p->pos >= 4 && memcmp(p->text + p->pos, "null", 4) == 0) {
                p->pos += 4;
                return new_value(JSON_NULL);
            }
            return NULL;
        default:
            return parse_number(p);
    }
}

Json *json_parse(const char *text) {
    Parser parser;
    Json *value;
    if (text == NULL) return NULL;
    parser.text = text;
    parser.len = strlen(text);
    parser.pos = 0;
    value = parse_value(&parser);
    if (value == NULL) return NULL;
    skip_ws(&parser);
    if (parser.pos != parser.len) { json_free(value); return NULL; }
    return value;
}

void json_free(Json *value) {
    size_t i;
    if (value == NULL) return;
    if (value->type == JSON_STRING) {
        free(value->string);
    } else if (value->type == JSON_ARRAY) {
        for (i = 0; i < value->count; i++) json_free(value->items[i]);
        free(value->items);
    } else if (value->type == JSON_OBJECT) {
        for (i = 0; i < value->count; i++) {
            free(value->keys[i]);
            json_free(value->values[i]);
        }
        free(value->keys);
        free(value->values);
    }
    free(value);
}

const Json *json_get(const Json *root, const char *path) {
    const Json *current = root;
    const char *cursor = path;
    if (root == NULL || path == NULL) return NULL;
    while (current != NULL && *cursor != '\0') {
        const char *dot = strchr(cursor, '.');
        size_t key_len = dot != NULL ? (size_t)(dot - cursor) : strlen(cursor);
        if (current->type == JSON_OBJECT) {
            size_t i;
            const Json *next = NULL;
            for (i = 0; i < current->count; i++) {
                if (strlen(current->keys[i]) == key_len
                    && memcmp(current->keys[i], cursor, key_len) == 0) {
                    next = current->values[i];
                    break;
                }
            }
            current = next;
        } else if (current->type == JSON_ARRAY) {
            size_t index = 0;
            size_t i;
            int valid = key_len > 0;
            for (i = 0; i < key_len; i++) {
                if (cursor[i] < '0' || cursor[i] > '9') { valid = 0; break; }
                index = index * 10 + (size_t)(cursor[i] - '0');
            }
            current = (valid && index < current->count) ? current->items[index] : NULL;
        } else {
            return NULL;
        }
        if (dot == NULL) break;
        cursor = dot + 1;
    }
    return current;
}

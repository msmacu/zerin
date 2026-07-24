#include "zerin.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#ifdef _WIN32

// Parse a root key name to its HKEY constant.
static HKEY parse_root_key(const char *path, const char **subpath) {
    if (strncmp(path, "HKLM\\", 5) == 0 || strncmp(path, "HKEY_LOCAL_MACHINE\\", 19) == 0) {
        *subpath = strchr(path, '\\') + 1;
        return HKEY_LOCAL_MACHINE;
    }
    if (strncmp(path, "HKCU\\", 5) == 0 || strncmp(path, "HKEY_CURRENT_USER\\", 18) == 0) {
        *subpath = strchr(path, '\\') + 1;
        return HKEY_CURRENT_USER;
    }
    if (strncmp(path, "HKCR\\", 5) == 0 || strncmp(path, "HKEY_CLASSES_ROOT\\", 18) == 0) {
        *subpath = strchr(path, '\\') + 1;
        return HKEY_CLASSES_ROOT;
    }
    if (strncmp(path, "HKU\\", 4) == 0 || strncmp(path, "HKEY_USERS\\", 11) == 0) {
        *subpath = strchr(path, '\\') + 1;
        return HKEY_USERS;
    }
    if (strncmp(path, "HKCC\\", 5) == 0 || strncmp(path, "HKEY_CURRENT_CONFIG\\", 20) == 0) {
        *subpath = strchr(path, '\\') + 1;
        return HKEY_CURRENT_CONFIG;
    }
    *subpath = NULL;
    return NULL;
}

static const char *reg_type_name(DWORD type) {
    switch (type) {
        case REG_SZ:            return "REG_SZ";
        case REG_EXPAND_SZ:     return "REG_EXPAND_SZ";
        case REG_DWORD:         return "REG_DWORD";
        case REG_QWORD:         return "REG_QWORD";
        case REG_BINARY:        return "REG_BINARY";
        case REG_MULTI_SZ:      return "REG_MULTI_SZ";
        default:                return "UNKNOWN";
    }
}

int cmd_reg_read(const task_t *task, task_result_t *result, char *cwd) {
    HKEY root;
    HKEY hkey = NULL;
    const char *subpath = NULL;
    LONG status;
    size_t cap = 4096;
    size_t len = 0;
    char *output = NULL;

    (void)cwd;

    if (task->num_args < 1 || !task->args[0]) {
        result->success = false;
        result->error_message = _strdup("Usage: reg_read <key_path> [value_name]");
        return -1;
    }

    root = parse_root_key(task->args[0], &subpath);
    if (!root || !subpath) {
        result->success = false;
        result->error_message = _strdup("Invalid registry path. Use HKLM\\, HKCU\\, etc.");
        return -1;
    }

    status = RegOpenKeyExA(root, subpath, 0, KEY_READ, &hkey);
    if (status != ERROR_SUCCESS) {
        result->success = false;
        result->error_code = (int32_t)status;
        result->error_message = _strdup("Failed to open registry key");
        return -1;
    }

    output = (char *)malloc(cap);
    if (!output) { RegCloseKey(hkey); return -1; }

    if (task->num_args >= 2 && task->args[1]) {
        // Read a specific value
        DWORD type = 0;
        DWORD data_size = 0;
        RegQueryValueExA(hkey, task->args[1], NULL, &type, NULL, &data_size);

        if (data_size > 0) {
            uint8_t *data = (uint8_t *)malloc(data_size);
            if (data && RegQueryValueExA(hkey, task->args[1], NULL, &type,
                                          data, &data_size) == ERROR_SUCCESS) {
                len += snprintf(output + len, cap - len,
                                "%s (%s) = ", task->args[1], reg_type_name(type));
                if (type == REG_SZ || type == REG_EXPAND_SZ) {
                    len += snprintf(output + len, cap - len, "%s\n", (char *)data);
                } else if (type == REG_DWORD && data_size >= 4) {
                    len += snprintf(output + len, cap - len, "%lu\n",
                                    *(unsigned long *)data);
                } else {
                    DWORD j;
                    for (j = 0; j < data_size && len + 4 < cap; j++)
                        len += snprintf(output + len, cap - len, "%02X ", data[j]);
                    len += snprintf(output + len, cap - len, "\n");
                }
            }
            if (data) free(data);
        } else {
            len += snprintf(output + len, cap - len, "Value not found\n");
        }
    } else {
        // Enumerate all values
        DWORD index = 0;
        char value_name[256];
        DWORD name_size;
        DWORD type;

        len += snprintf(output + len, cap - len,
                        "Values in %s:\n\n", task->args[0]);

        for (;;) {
            name_size = sizeof(value_name);
            status = RegEnumValueA(hkey, index, value_name, &name_size,
                                    NULL, &type, NULL, NULL);
            if (status != ERROR_SUCCESS) break;

            if (len + 512 >= cap) {
                cap *= 2;
                char *new_out = (char *)realloc(output, cap);
                if (!new_out) break;
                output = new_out;
            }

            len += snprintf(output + len, cap - len,
                            "  [%s] %s\n", reg_type_name(type), value_name);
            index++;
        }

        if (index == 0) {
            len += snprintf(output + len, cap - len, "  (no values)\n");
        }
    }

    RegCloseKey(hkey);
    output[len] = '\0';
    result->success = true;
    result->output = output;
    return 0;
}

int cmd_reg_write(const task_t *task, task_result_t *result, char *cwd) {
    HKEY root;
    HKEY hkey = NULL;
    const char *subpath = NULL;
    LONG status;

    (void)cwd;

    if (task->num_args < 3 || !task->args[0] || !task->args[1] || !task->args[2]) {
        result->success = false;
        result->error_message = _strdup("Usage: reg_write <key_path> <value_name> <data>");
        return -1;
    }

    root = parse_root_key(task->args[0], &subpath);
    if (!root || !subpath) {
        result->success = false;
        result->error_message = _strdup("Invalid registry path");
        return -1;
    }

    status = RegCreateKeyExA(root, subpath, 0, NULL, 0,
                              KEY_WRITE, NULL, &hkey, NULL);
    if (status != ERROR_SUCCESS) {
        result->success = false;
        result->error_code = (int32_t)status;
        result->error_message = _strdup("Failed to create/open registry key");
        return -1;
    }

    status = RegSetValueExA(hkey, task->args[1], 0, REG_SZ,
                             (const BYTE *)task->args[2],
                             (DWORD)(strlen(task->args[2]) + 1));
    RegCloseKey(hkey);

    if (status != ERROR_SUCCESS) {
        result->success = false;
        result->error_code = (int32_t)status;
        result->error_message = _strdup("Failed to set registry value");
        return -1;
    }

    char msg[512];
    snprintf(msg, sizeof(msg), "Set %s\\%s = %s",
             task->args[0], task->args[1], task->args[2]);
    result->success = true;
    result->output = _strdup(msg);
    return 0;
}

#endif // _WIN32

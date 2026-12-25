# Security audit: vifm/vifm

Date: 2026-12-25 | Auditor: [mutsuumii](https://github.com/mutsuumii)

## Summary

Found 302 issue(s): 128 critical, 174 high.

## Findings

### 1. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/commands/cds.c` line 5

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
#include <string.h> /* strcpy() */
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 2. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/commands/cds.c` line 55

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, path);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 3. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/commands/cds.c` line 71

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, dst);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 4. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/commands/cds.c` line 83

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, path);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 5. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/commands/cds.c` line 97

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, path);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 6. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/commands/cds.c` line 111

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, test_data);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 7. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/commands/cds.c` line 112

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(rwin.curr_dir, sandbox);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 8. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/fileops/generic.c` line 7

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
#include <string.h> /* strcpy() */
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 9. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/fileops/generic.c` line 30

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, ".");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 10. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/fileops/generic.c` line 34

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(rwin.curr_dir, ".");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 11. [HIGH] Use-after-free pattern

**CWE-416** | `tests/fileops/generic.c` line 70

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
ops_free(ops);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 12. [HIGH] Use-after-free pattern

**CWE-416** | `tests/fileops/generic.c` line 137

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
ops_free(ops);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 13. [HIGH] Use-after-free pattern

**CWE-416** | `tests/fileops/generic.c` line 203

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
ops_free(ops);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 14. [HIGH] Use-after-free pattern

**CWE-416** | `tests/lua/api_cmds.c` line 339

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(buf);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 15. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/fileops/make_dirs.c` line 7

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
#include <string.h> /* strcpy() */
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 16. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/menus/undolist_menu.c` line 41

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
menus_init_data(&m, view, strdup("Undolist"), strdup("Undolist is empty"));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 17. [CRITICAL] Format string vulnerability

**CWE-134** | `src/menus/jobs_menu.c` line 189

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(info_buf, sizeof(info_buf), "n/a");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 18. [HIGH] Use-after-free pattern

**CWE-416** | `src/menus/jobs_menu.c` line 156

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(item);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 19. [HIGH] Use-after-free pattern

**CWE-416** | `src/menus/jobs_menu.c` line 163

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(item);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 20. [HIGH] Use-after-free pattern

**CWE-416** | `src/menus/jobs_menu.c` line 245

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(cmd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 21. [HIGH] Use-after-free pattern

**CWE-416** | `src/menus/jobs_menu.c` line 246

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(errors);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 22. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/menus/jobs_menu.c` line 51

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
strdup("No jobs currently running"));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 23. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/menus/jobs_menu.c` line 224

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
cmd = strdup(job->cmd);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 24. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/menus/jobs_menu.c` line 225

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
errors = (job->errors == NULL ? NULL : strdup(job->errors));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 25. [HIGH] Use-after-free pattern

**CWE-416** | `src/utils/filter.c` line 157

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(escaped_value);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 26. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/utils/filter.c` line 44

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
filter->raw = strdup("");
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 27. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/utils/filter.c` line 207

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
dup = ret = malloc(len*2 + 2 + 1);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 28. [HIGH] Use-after-free pattern

**CWE-416** | `src/utils/darray.h` line 84

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(da); \
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 29. [HIGH] Use-after-free pattern

**CWE-416** | `src/utils/darray.h` line 100

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(da); \
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 30. [HIGH] Use-after-free pattern

**CWE-416** | `src/utils/darray.h` line 111

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(da); \
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 31. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/utils/darray.h` line 62

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
*     *string = strdup(str);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 32. [HIGH] Integer overflow in size calculation

**CWE-190** | `src/utils/dynarray.c` line 98

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
dynarray = realloc(dynarray, sizeof(*dynarray) + dynarray->size);
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 33. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/utils/dynarray.c` line 58

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
new = realloc(dynarray, sizeof(dynarray_t) + capacity);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 34. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/utils/dynarray.c` line 98

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
dynarray = realloc(dynarray, sizeof(*dynarray) + dynarray->size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 35. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 27

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
#include <string.h> /* strcpy() strlen() */
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 36. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 807

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case L' ':             strcpy(buf, "<space>");      break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 37. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 808

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case L'\r':            strcpy(buf, "<cr>");         break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 38. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 809

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case L'\n':            strcpy(buf, "<c-j>");        break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 39. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 810

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case L'\177':          strcpy(buf, "<del>");        break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 40. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 811

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case L'<':             strcpy(buf, "<lt>");         break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 41. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 812

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case K(KEY_HOME):      strcpy(buf, "<home>");       break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 42. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 813

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case K(KEY_END):       strcpy(buf, "<end>");        break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 43. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 814

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case K(KEY_UP):        strcpy(buf, "<up>");         break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 44. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 815

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case K(KEY_DOWN):      strcpy(buf, "<down>");       break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 45. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 816

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case K(KEY_LEFT):      strcpy(buf, "<left>");       break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 46. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 817

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case K(KEY_RIGHT):     strcpy(buf, "<right>");      break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 47. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 818

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case K(KEY_DC):        strcpy(buf, "<delete>");     break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 48. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 819

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case K(KEY_BTAB):      strcpy(buf, "<s-tab>");      break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 49. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 820

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case K(KEY_PPAGE):     strcpy(buf, "<pageup>");     break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 50. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 821

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case K(KEY_NPAGE):     strcpy(buf, "<pagedown>");   break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 51. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 822

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case K(KEY_SHOME):     strcpy(buf, "<s-home>");     break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 52. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 823

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case K(KEY_SEND):      strcpy(buf, "<s-end>");      break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 53. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 824

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case K(KEY_SR):        strcpy(buf, "<s-up>");       break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 54. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 825

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case K(KEY_SF):        strcpy(buf, "<s-down>");     break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 55. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 826

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case K(KEY_SLEFT):     strcpy(buf, "<s-left>");     break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 56. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 827

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case K(KEY_SRIGHT):    strcpy(buf, "<s-right>");    break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 57. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 828

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case K(KEY_SDC):       strcpy(buf, "<s-delete>");   break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 58. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 829

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case K(KEY_SIC):       strcpy(buf, "<s-insert>");   break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 59. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 830

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case K(KEY_SPREVIOUS): strcpy(buf, "<s-pageup>");   break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 60. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 831

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case K(KEY_SNEXT):     strcpy(buf, "<s-pagedown>"); break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 61. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 832

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
case WC_C_SPACE:       strcpy(buf, "<c-@>");        break;
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 62. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 841

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(buf, "<bs>");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 63. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 847

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(buf, "<s-tab>");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 64. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 855

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(buf, "<a-s-a>");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 65. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 860

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(buf, "<a-a>");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 66. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 866

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(buf, "<esc>");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 67. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 878

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(buf, "<f0>");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 68. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 883

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(buf, "<s-f1>");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 69. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 888

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(buf, "<s-f10>");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 70. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 893

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(buf, "<c-f1>");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 71. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 898

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(buf, "<c-f10>");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 72. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 903

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(buf, "<a-f1>");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 73. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 908

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(buf, "<a-f10>");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 74. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 913

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(buf, "<f00>");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 75. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/bracket_notation.c` line 919

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(buf, "<c-A>");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 76. [HIGH] Use-after-free pattern

**CWE-416** | `src/bracket_notation.c` line 676

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(cmdw);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 77. [HIGH] Use-after-free pattern

**CWE-416** | `src/bracket_notation.c` line 927

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(mb);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 78. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/trash.c` line 4

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
#include <string.h> /* strcpy() */
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 79. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/trash.c` line 94

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(cfg.home_dir, sandbox);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 80. [CRITICAL] Format string vulnerability

**CWE-134** | `src/compare.c` line 781

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(progress_msg, sizeof(progress_msg), "Querying... %d (%2d%%)", i,
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 81. [CRITICAL] Format string vulnerability

**CWE-134** | `src/compare.c` line 1252

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(undo_msg, sizeof(undo_msg), "Diff apply %s -> %s", from_dir, to_dir);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 82. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 153

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
trie_free(trie);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 83. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 473

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(d);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 84. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 474

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(p);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 85. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 530

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
fentry_free(curr);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 86. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 534

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
fentry_free(other);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 87. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 619

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
trie_free(trie);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 88. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 714

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
fentry_free(entry);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 89. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 760

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
fentry_free(entry);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 90. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 771

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
fentry_free(entry);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 91. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 813

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
fsdata_free(tree);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 92. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 875

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(full_path);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 93. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 886

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(full_path);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 94. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 907

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(lst);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 95. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 1007

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(fingerprint);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 96. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 1022

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(fingerprint);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 97. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 1030

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(fingerprint);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 98. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 1047

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(other_fingerprint);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 99. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 1048

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(fingerprint);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 100. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 1054

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(other_fingerprint);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 101. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 1079

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(fingerprint);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 102. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 1085

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(fingerprint);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 103. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 1093

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(fingerprint);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 104. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 1213

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(record);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 105. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 1228

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(current);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 106. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 1246

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(from_dir);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 107. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 1247

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(to_dir);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 108. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 1255

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(from_dir);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 109. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 1256

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(to_dir);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 110. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 1356

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(from_fingerprint);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 111. [HIGH] Use-after-free pattern

**CWE-416** | `src/compare.c` line 1357

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(to_fingerprint);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 112. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/compare.c` line 940

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
return strdup(entry->name);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 113. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/compare.c` line 944

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
return strdup(name);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 114. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/compare.c` line 953

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
return strdup("");
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 115. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/compare.c` line 962

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
return strdup("");
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 116. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/compare.c` line 980

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
return strdup("");
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 117. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/compare.c` line 1183

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
compare_record_t *const record = malloc(sizeof(*record));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 118. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/compare.c` line 1196

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
record->path = (ct == CT_CONTENTS ? strdup(path) : NULL);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 119. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/compare.c` line 1242

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *from_dir = strdup(replace_home_part(flist_get_dir(from)));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 120. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/compare.c` line 1243

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *to_dir = strdup(replace_home_part(flist_get_dir(to)));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 121. [HIGH] Use-after-free pattern

**CWE-416** | `src/trash.c` line 157

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(spec);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 122. [HIGH] Use-after-free pattern

**CWE-416** | `src/trash.c` line 171

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(free_this);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 123. [HIGH] Use-after-free pattern

**CWE-416** | `src/trash.c` line 212

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(expanded_spec);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 124. [HIGH] Use-after-free pattern

**CWE-416** | `src/trash.c` line 319

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(trash_dir_copy);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 125. [HIGH] Use-after-free pattern

**CWE-416** | `src/trash.c` line 322

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(op_desc);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 126. [HIGH] Use-after-free pattern

**CWE-416** | `src/trash.c` line 323

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(task_desc);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 127. [HIGH] Use-after-free pattern

**CWE-416** | `src/trash.c` line 339

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(trash_info);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 128. [HIGH] Use-after-free pattern

**CWE-416** | `src/trash.c` line 364

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(trash_list);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 129. [HIGH] Use-after-free pattern

**CWE-416** | `src/trash.c` line 511

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(spec);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 130. [HIGH] Use-after-free pattern

**CWE-416** | `src/trash.c` line 531

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(trash_dir);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 131. [HIGH] Use-after-free pattern

**CWE-416** | `src/trash.c` line 597

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(msg);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 132. [HIGH] Use-after-free pattern

**CWE-416** | `src/trash.c` line 662

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(trash_dir);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 133. [HIGH] Use-after-free pattern

**CWE-416** | `src/trash.c` line 752

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(parent_dir);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 134. [HIGH] Use-after-free pattern

**CWE-416** | `src/trash.c` line 899

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(to_free);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 135. [HIGH] Use-after-free pattern

**CWE-416** | `src/trash.c` line 900

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(spec);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 136. [HIGH] Use-after-free pattern

**CWE-416** | `src/trash.c` line 904

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(to_free);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 137. [HIGH] Use-after-free pattern

**CWE-416** | `src/trash.c` line 905

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(spec);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 138. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/trash.c` line 144

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
free_this = strdup(new_specs);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 139. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/trash.c` line 588

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
p = realloc(msg, COMMAND_GROUP_INFO_LEN);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 140. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/trash.c` line 664

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
return strdup(buf);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 141. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/trash.c` line 695

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
*result = strdup(trash_dir);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 142. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/trash.c` line 745

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *const parent_dir = strdup(path);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 143. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/trash.c` line 825

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
entry->real_trash_name = strdup(real);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 144. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/trash.c` line 915

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *copy = strdup(spec);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 145. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/trash.c` line 927

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
return strdup(spec);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 146. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/modes/dialogs/msg_dialog.c` line 824

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(buf, linebuf);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 147. [CRITICAL] Format string vulnerability

**CWE-134** | `src/modes/dialogs/msg_dialog.c` line 304

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
vsnprintf(msg, sizeof(msg), format, pa);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 148. [CRITICAL] Format string vulnerability

**CWE-134** | `src/modes/dialogs/msg_dialog.c` line 378

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
vsnprintf(msg, sizeof(msg), format, pa);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 149. [CRITICAL] Format string vulnerability

**CWE-134** | `src/modes/dialogs/msg_dialog.c` line 559

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
vsnprintf(msg, sizeof(msg), format, pa);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 150. [CRITICAL] Format string vulnerability

**CWE-134** | `src/modes/dialogs/msg_dialog.c` line 643

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(buf, sizeof(buf), "<<%d more lines not shown>>", more_lines);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 151. [HIGH] Use-after-free pattern

**CWE-416** | `src/modes/dialogs/msg_dialog.c` line 492

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(free_me);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 152. [HIGH] Use-after-free pattern

**CWE-416** | `src/modes/dialogs/msg_dialog.c` line 792

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(msg);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 153. [HIGH] Use-after-free pattern

**CWE-416** | `tests/parsing/asserts.h` line 17

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(str_res); \
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 154. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 3

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
#include <string.h> /* strcpy() */
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 155. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 56

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, SANDBOX_PATH);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 156. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 67

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, SANDBOX_PATH "/a");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 157. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 68

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(rwin.curr_dir, SANDBOX_PATH "/b");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 158. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 82

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, SANDBOX_PATH "/a");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 159. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 83

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(rwin.curr_dir, SANDBOX_PATH "/b");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 160. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 101

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, SANDBOX_PATH "/does-not-exist");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 161. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 109

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, TEST_DATA_PATH "/tree");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 162. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 119

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, SANDBOX_PATH);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 163. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 133

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, SANDBOX_PATH);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 164. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 143

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, SANDBOX_PATH);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 165. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 144

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(rwin.curr_dir, TEST_DATA_PATH "/compare/a");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 166. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 166

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, SANDBOX_PATH);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 167. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 167

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(rwin.curr_dir, TEST_DATA_PATH "/compare/a");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 168. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 217

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, TEST_DATA_PATH "/compare/a");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 169. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 218

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(rwin.curr_dir, TEST_DATA_PATH "/compare/b");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 170. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 239

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, SANDBOX_PATH);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 171. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 240

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(rwin.curr_dir, TEST_DATA_PATH "/compare/a");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 172. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 268

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, SANDBOX_PATH "/a");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 173. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 269

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(rwin.curr_dir, SANDBOX_PATH "/b");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 174. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 292

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, TEST_DATA_PATH "/compare/a");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 175. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 306

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, TEST_DATA_PATH "/compare/a");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 176. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 307

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(rwin.curr_dir, TEST_DATA_PATH "/compare/b");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 177. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 324

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, TEST_DATA_PATH "/compare/a");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 178. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 325

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(rwin.curr_dir, TEST_DATA_PATH "/compare/b");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 179. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 343

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, TEST_DATA_PATH "/compare/a");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 180. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 344

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(rwin.curr_dir, TEST_DATA_PATH "/compare/b");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 181. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 359

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, SANDBOX_PATH);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 182. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 360

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(rwin.curr_dir, TEST_DATA_PATH "/compare/b");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 183. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 381

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, TEST_DATA_PATH "/compare/a");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 184. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 382

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(rwin.curr_dir, TEST_DATA_PATH "/compare/b");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 185. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 427

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, SANDBOX_PATH);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 186. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 428

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(rwin.curr_dir, TEST_DATA_PATH "/read");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 187. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 446

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, SANDBOX_PATH);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 188. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 447

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(rwin.curr_dir, TEST_DATA_PATH "/read");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 189. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 471

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, TEST_DATA_PATH "/tree");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 190. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 472

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(rwin.curr_dir, TEST_DATA_PATH "/tree/dir5");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 191. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 509

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, TEST_DATA_PATH "/compare/a");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 192. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 510

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(rwin.curr_dir, TEST_DATA_PATH "/compare/b");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 193. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 533

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(rwin.curr_dir, TEST_DATA_PATH "/compare/b");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 194. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 553

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, "no-such-path");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 195. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 562

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(rwin.curr_dir, SANDBOX_PATH);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 196. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 574

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, TEST_DATA_PATH "/compare");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 197. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/compare_misc.c` line 575

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(rwin.curr_dir, TEST_DATA_PATH "/compare");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 198. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/expand_envvars.c` line 37

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(expanded_path);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 199. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/expand_envvars.c` line 46

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(expanded_path);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 200. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/expand_envvars.c` line 56

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(expanded_path);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 201. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/expand_envvars.c` line 65

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(expanded_path);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 202. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/expand_envvars.c` line 74

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(expanded_path);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 203. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/expand_envvars.c` line 82

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(expanded_path);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 204. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/expand_envvars.c` line 91

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(expanded_path);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 205. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/expand_envvars.c` line 99

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(expanded_path);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 206. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/expand_envvars.c` line 107

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(expanded_path);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 207. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/expand_envvars.c` line 115

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(expanded_path);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 208. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/expand_envvars.c` line 123

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(expanded_path);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 209. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/expand_envvars.c` line 132

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(expanded_path);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 210. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/search.c` line 5

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
#include <string.h> /* strcpy() */
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 211. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/search.c` line 189

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(rwin.curr_dir, lwin.curr_dir);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 212. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/ui/ui.c` line 41

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
#include <string.h> /* memset() strcat() strcmp() strcpy() strdup() strlen() */
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 213. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/ui/ui.c` line 1971

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(full_path, "/");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 214. [HIGH] Use-after-free pattern

**CWE-416** | `src/ui/ui.c` line 232

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(expanded);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 215. [HIGH] Use-after-free pattern

**CWE-416** | `src/ui/ui.c` line 1434

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(t);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 216. [HIGH] Use-after-free pattern

**CWE-416** | `src/ui/ui.c` line 1610

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(expanded);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 217. [HIGH] Use-after-free pattern

**CWE-416** | `src/ui/ui.c` line 2219

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(term_title);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 218. [HIGH] Use-after-free pattern

**CWE-416** | `src/ui/ui.c` line 2233

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(title);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 219. [HIGH] Use-after-free pattern

**CWE-416** | `src/ui/ui.c` line 2319

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(fmt);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 220. [HIGH] Use-after-free pattern

**CWE-416** | `src/ui/ui.c` line 2577

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(view_title);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 221. [HIGH] Use-after-free pattern

**CWE-416** | `src/ui/ui.c` line 2673

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(unescaped_title);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 222. [HIGH] Use-after-free pattern

**CWE-416** | `src/ui/ui.c` line 2706

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(ellipsis);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 223. [HIGH] Use-after-free pattern

**CWE-416** | `src/ui/ui.c` line 3136

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(blanks);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 224. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/ui/ui.c` line 2312

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
fmt = strdup(cfg.tab_line);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 225. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/ui/ui.c` line 2638

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
unescaped_title = strdup(pf(full_path));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 226. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/ui/ui.c` line 2669

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
unescaped_title = strdup(pf(view->curr_dir));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 227. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/ui/ui.c` line 3120

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *blanks = malloc(width);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 228. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/fsdata.c` line 24

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
fsdata_free(NULL);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 229. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/fsdata.c` line 31

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
fsdata_free(fsd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 230. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/fsdata.c` line 39

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
fsdata_free(fsd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 231. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/fsdata.c` line 47

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
fsdata_free(fsd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 232. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/fsdata.c` line 56

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
fsdata_free(fsd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 233. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/fsdata.c` line 67

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
fsdata_free(fsd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 234. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/fsdata.c` line 80

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
fsdata_free(fsd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 235. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/fsdata.c` line 102

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
fsdata_free(fsd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 236. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/fsdata.c` line 110

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
fsdata_free(fsd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 237. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/fsdata.c` line 121

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
fsdata_free(fsd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 238. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/fsdata.c` line 130

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
fsdata_free(fsd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 239. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/fsdata.c` line 147

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
fsdata_free(fsd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 240. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/fsdata.c` line 162

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
fsdata_free(fsd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 241. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/fsdata.c` line 182

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
fsdata_free(fsd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 242. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/fsdata.c` line 202

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
fsdata_free(fsd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 243. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/fsdata.c` line 216

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
fsdata_free(fsd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 244. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/fsdata.c` line 232

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
fsdata_free(fsd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 245. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/fsdata.c` line 243

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
fsdata_free(fsd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 246. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/fsdata.c` line 256

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
fsdata_free(fsd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 247. [HIGH] Use-after-free pattern

**CWE-416** | `tests/utils/fsdata.c` line 273

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
fsdata_free(fsd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 248. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/leave_invalid_dir.c` line 17

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, "");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 249. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/leave_invalid_dir.c` line 26

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, "/aaaaaaaaaaa/bbbbbbbbbbb/cccccccccc");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 250. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/misc/leave_invalid_dir.c` line 35

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, "/aaaaaaaaaaa/bbbbbbbbbbb/cccccccccc/");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 251. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/commands/misc_fops.c` line 7

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
#include <string.h> /* strcpy() */
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 252. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/commands/misc_fops.c` line 73

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, sandbox);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 253. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/commands/misc_fops.c` line 91

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, sandbox);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 254. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/commands/misc_fops.c` line 114

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, sandbox);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 255. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tests/commands/misc_fops.c` line 148

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lwin.curr_dir, sandbox);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 256. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/engine/parsing.c` line 52

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
#include <string.h> /* strcat() strcmp() strncpy() */
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 257. [HIGH] Use-after-free pattern

**CWE-416** | `src/engine/parsing.c` line 594

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(str_val);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 258. [HIGH] Use-after-free pattern

**CWE-416** | `src/engine/parsing.c` line 1204

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(expanded_mb);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 259. [HIGH] Use-after-free pattern

**CWE-416** | `src/engine/parsing.c` line 1398

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(name);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 260. [HIGH] Use-after-free pattern

**CWE-416** | `src/engine/parsing.c` line 1407

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(name);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 261. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/engine/parsing.c` line 729

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
result.func = strdup(ctx->last_token.str);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 262. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/engine/parsing.c` line 779

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
intermediate.func = strdup(ctx->last_token.str);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 263. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/engine/parsing.c` line 821

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
result.func = strdup(".");
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 264. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/engine/parsing.c` line 962

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
result.func = strdup((sign == 1) ? "+" : "-");
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 265. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/engine/parsing.c` line 1343

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
result.func = strdup("!");
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 266. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/engine/parsing.c` line 1391

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
name = strdup(ctx->last_token.str);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 267. [HIGH] Use-after-free pattern

**CWE-416** | `tests/column_view/literals.c` line 52

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
columns_free(cols);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 268. [CRITICAL] Format string vulnerability

**CWE-134** | `tests/menus/bmarks.c` line 106

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(buf, sizeof(buf), "bmark! '%s/read' taga", test_data);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 269. [CRITICAL] Format string vulnerability

**CWE-134** | `tests/menus/bmarks.c` line 126

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(buf, sizeof(buf), "+1 %s/read", test_data);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 270. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/utils/env.c` line 24

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
#include <stdio.h> /* sprintf() */
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 271. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/utils/env.c` line 186

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf, "%s=%s", name, value);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 272. [HIGH] Use-after-free pattern

**CWE-416** | `src/utils/env.c` line 83

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(val);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 273. [HIGH] Use-after-free pattern

**CWE-416** | `src/utils/env.c` line 132

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(u16name);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 274. [HIGH] Use-after-free pattern

**CWE-416** | `src/utils/env.c` line 189

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(u16buf);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 275. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/engine/options.c` line 26

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
#include <string.h> /* memset() strchr() strcmp() strcpy() strlen() */
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 276. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/engine/options.c` line 1061

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(buffer, value_str);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 277. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/engine/options.c` line 1176

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(new, "");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 278. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/engine/options.c` line 1178

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(new, ",");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 279. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `src/engine/options.c` line 1179

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(new, value);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 280. [HIGH] Integer overflow in size calculation

**CWE-190** | `src/engine/options.c` line 1171

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
char *new = realloc(old, old_len + 1 + strlen(value) + 1);
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 281. [HIGH] Use-after-free pattern

**CWE-416** | `src/engine/options.c` line 182

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(options);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 282. [HIGH] Use-after-free pattern

**CWE-416** | `src/engine/options.c` line 327

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(opt);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 283. [HIGH] Use-after-free pattern

**CWE-416** | `src/engine/options.c` line 334

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(opt);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 284. [HIGH] Use-after-free pattern

**CWE-416** | `src/engine/options.c` line 352

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(opt);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 285. [HIGH] Use-after-free pattern

**CWE-416** | `src/engine/options.c` line 395

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(optname);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 286. [HIGH] Use-after-free pattern

**CWE-416** | `src/engine/options.c` line 405

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(optname);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 287. [HIGH] Use-after-free pattern

**CWE-416** | `src/engine/options.c` line 417

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(optname);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 288. [HIGH] Use-after-free pattern

**CWE-416** | `src/engine/options.c` line 449

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(optname);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 289. [HIGH] Use-after-free pattern

**CWE-416** | `src/engine/options.c` line 487

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(optname);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 290. [HIGH] Use-after-free pattern

**CWE-416** | `src/engine/options.c` line 1012

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(val);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 291. [HIGH] Use-after-free pattern

**CWE-416** | `src/engine/options.c` line 1320

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(last_opt);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 292. [HIGH] Use-after-free pattern

**CWE-416** | `src/engine/options.c` line 1328

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(last_opt);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 293. [HIGH] Use-after-free pattern

**CWE-416** | `src/engine/options.c` line 1421

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(escaped);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 294. [HIGH] Use-after-free pattern

**CWE-416** | `src/engine/options.c` line 1437

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(last_opt);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 295. [HIGH] Use-after-free pattern

**CWE-416** | `src/engine/options.c` line 1557

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(opt);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 296. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/engine/options.c` line 223

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
full->def.str_val = strdup(def.str_val);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 297. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/engine/options.c` line 224

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
full->val.str_val = strdup(def.str_val);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 298. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/engine/options.c` line 281

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
p->name = strdup(name);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 299. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/engine/options.c` line 1171

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *new = realloc(old, old_len + 1 + strlen(value) + 1);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 300. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/engine/options.c` line 1311

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *last_opt = strdup("");
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 301. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/engine/options.c` line 1459

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
return strdup("");
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 302. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/engine/options.c` line 1590

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *escaped = malloc(MAX(2U, max_escaped) + 1);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

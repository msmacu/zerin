#include "zerin.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#ifdef _WIN32
#pragma comment(lib, "gdi32.lib")

int cmd_screenshot(const task_t *task, task_result_t *result, char *cwd) {
    HDC hdc_screen = NULL;
    HDC hdc_mem = NULL;
    HBITMAP hbm = NULL;
    HBITMAP hbm_old = NULL;
    uint8_t *pixels = NULL;
    uint8_t *bmp_data = NULL;
    int ret = -1;
    int width, height;
    DWORD pixel_size, bmp_size;
    BITMAPINFOHEADER bi;
    BITMAPFILEHEADER bf;

    (void)task; (void)cwd;

    // Get screen dimensions
    width = GetSystemMetrics(SM_CXSCREEN);
    height = GetSystemMetrics(SM_CYSCREEN);

    if (width <= 0 || height <= 0) {
        result->success = false;
        result->error_code = -1;
        result->error_message = _strdup("Failed to get screen dimensions");
        return -1;
    }

    // Create compatible DC and bitmap
    hdc_screen = GetDC(NULL);
    if (!hdc_screen) goto fail;

    hdc_mem = CreateCompatibleDC(hdc_screen);
    if (!hdc_mem) goto fail;

    hbm = CreateCompatibleBitmap(hdc_screen, width, height);
    if (!hbm) goto fail;

    hbm_old = (HBITMAP)SelectObject(hdc_mem, hbm);

    // Copy screen to bitmap
    if (!BitBlt(hdc_mem, 0, 0, width, height, hdc_screen, 0, 0, SRCCOPY)) goto fail;

    SelectObject(hdc_mem, hbm_old);

    // Set up BITMAPINFOHEADER
    memset(&bi, 0, sizeof(bi));
    bi.biSize = sizeof(BITMAPINFOHEADER);
    bi.biWidth = width;
    bi.biHeight = height;
    bi.biPlanes = 1;
    bi.biBitCount = 24;
    bi.biCompression = BI_RGB;

    // Calculate sizes (rows padded to 4-byte boundary)
    DWORD row_size = ((width * 3 + 3) & ~3);
    // Guard against integer overflow in pixel_size = row_size * height
    if (row_size > 0 && (DWORD)height > UINT_MAX / row_size) {
        result->success = false;
        result->error_code = -1;
        result->error_message = _strdup("Screen dimensions too large (overflow)");
        goto cleanup;
    }
    pixel_size = row_size * (DWORD)height;
    bmp_size = sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER) + pixel_size;

    pixels = (uint8_t *)malloc(pixel_size);
    if (!pixels) goto fail;

    // Get the pixel data
    if (!GetDIBits(hdc_mem, hbm, 0, (UINT)height, pixels,
                   (BITMAPINFO *)&bi, DIB_RGB_COLORS)) goto fail;

    // Build BMP file in memory
    bmp_data = (uint8_t *)malloc(bmp_size);
    if (!bmp_data) goto fail;

    memset(&bf, 0, sizeof(bf));
    bf.bfType = 0x4D42; // "BM"
    bf.bfSize = bmp_size;
    bf.bfOffBits = sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER);

    memcpy(bmp_data, &bf, sizeof(bf));
    memcpy(bmp_data + sizeof(bf), &bi, sizeof(bi));
    memcpy(bmp_data + sizeof(bf) + sizeof(bi), pixels, pixel_size);

    // Set result
    result->success = true;
    result->data = bmp_data;
    result->data_len = bmp_size;
    bmp_data = NULL; // ownership transferred

    {
        char msg[128];
        snprintf(msg, sizeof(msg), "OK (%dx%d, %lu bytes)",
                 width, height, (unsigned long)bmp_size);
        result->output = _strdup(msg);
    }
    ret = 0;
    goto cleanup;

fail:
    result->success = false;
    result->error_code = (int32_t)GetLastError();
    result->error_message = _strdup("ERR 901: failed");

cleanup:
    if (pixels) free(pixels);
    if (bmp_data) free(bmp_data);
    if (hbm) DeleteObject(hbm);
    if (hdc_mem) DeleteDC(hdc_mem);
    if (hdc_screen) ReleaseDC(NULL, hdc_screen);
    return ret;
}

#endif // _WIN32

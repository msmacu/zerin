#include <windows.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "dxgi_capture.h"
#include "obf_strings_gen.h"

#ifdef _WIN32

/* ── DXGI Desktop Duplication capture ─────────────────────────────────
 * GPU-accelerated screen capture via IDXGIOutputDuplication.
 * All COM interfaces use manual vtable definitions to avoid requiring
 * the DirectX SDK headers at compile time.
 * d3d11.dll and dxgi.dll are loaded dynamically — no link-time deps.
 * ──────────────────────────────────────────────────────────────────── */

/* ── Forward declarations for COM GUIDs ───────────────────────────── */

static const GUID IID_IDXGIFactory1_local = {
    0x770aae78, 0xf26f, 0x4dba,
    {0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87}
};

static const GUID IID_IDXGIOutput1_local = {
    0x00cddea8, 0x939b, 0x4b83,
    {0xa3, 0x40, 0xa6, 0x85, 0x22, 0x66, 0x66, 0xcc}
};

static const GUID IID_ID3D11Texture2D_local = {
    0x6f15aaf2, 0xd208, 0x4e89,
    {0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c}
};

/* ── Minimal COM vtable structures ────────────────────────────────── */

/* IUnknown base — use system-provided IUnknownVtbl from unknwnbase.h */

/* DXGI_MODE_DESC */
typedef struct {
    UINT Width, Height;
    struct { UINT Numerator, Denominator; } RefreshRate;
    UINT Format;     /* DXGI_FORMAT */
    UINT ScanlineOrdering;
    UINT Scaling;
} DXGI_MODE_DESC;

/* DXGI_OUTPUT_DESC */
typedef struct {
    WCHAR DeviceName[32];
    RECT  DesktopCoordinates;
    BOOL  AttachedToDesktop;
    UINT  Rotation;
    HMONITOR Monitor;
} DXGI_OUTPUT_DESC;

/* DXGI_OUTDUPL_DESC */
typedef struct {
    DXGI_MODE_DESC ModeDesc;
    UINT Rotation;
    BOOL DesktopImageInSystemMemory;
} DXGI_OUTDUPL_DESC;

/* DXGI_OUTDUPL_FRAME_INFO */
typedef struct {
    LARGE_INTEGER LastPresentTime;
    LARGE_INTEGER LastMouseUpdateTime;
    UINT AccumulatedFrames;
    BOOL ReceivedNewFrame;
    /* Mouse info follows but we don't need it */
    UINT ProtectedContentMaskedOut;
    struct {
        BOOL Visible;
        POINT Position;
        struct { UINT Width, Height, Pitch; BOOL IsPointerShapeUpdated; } PointerShapeInfo;
    } PointerPosition;
    UINT TotalMetadataBufferSize;
    UINT PointerShapeBufferSize;
} DXGI_OUTDUPL_FRAME_INFO;

/* DXGI_MAPPED_RECT */
typedef struct {
    INT   Pitch;
    BYTE *pBits;
} DXGI_MAPPED_RECT;

/* D3D11_TEXTURE2D_DESC */
typedef struct {
    UINT Width, Height;
    UINT MipLevels, ArraySize;
    UINT Format;  /* DXGI_FORMAT */
    struct { UINT Count, Quality; } SampleDesc;
    UINT Usage;   /* D3D11_USAGE */
    UINT BindFlags;
    UINT CPUAccessFlags;
    UINT MiscFlags;
} D3D11_TEXTURE2D_DESC;

/* D3D11_MAPPED_SUBRESOURCE */
typedef struct {
    void *pData;
    UINT  RowPitch;
    UINT  DepthPitch;
} D3D11_MAPPED_SUBRESOURCE;

/* ── COM vtable definitions (minimal, only methods we call) ──────── */

/* IDXGIOutputDuplication vtable */
typedef struct {
    /* IUnknown */
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void*, const GUID*, void**);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void*);
    ULONG   (STDMETHODCALLTYPE *Release)(void*);
    /* IDXGIObject */
    HRESULT (STDMETHODCALLTYPE *SetPrivateData)(void*, const GUID*, UINT, const void*);
    HRESULT (STDMETHODCALLTYPE *SetPrivateDataInterface)(void*, const GUID*, void*);
    HRESULT (STDMETHODCALLTYPE *GetPrivateData)(void*, const GUID*, UINT*, void*);
    HRESULT (STDMETHODCALLTYPE *GetParent)(void*, const GUID*, void**);
    /* IDXGIOutputDuplication */
    void    (STDMETHODCALLTYPE *GetDesc)(void*, DXGI_OUTDUPL_DESC*);
    HRESULT (STDMETHODCALLTYPE *AcquireNextFrame)(void*, UINT, DXGI_OUTDUPL_FRAME_INFO*, void**);
    HRESULT (STDMETHODCALLTYPE *GetFrameDirtyRects)(void*, UINT, RECT*, UINT*);
    HRESULT (STDMETHODCALLTYPE *GetFrameMoveRects)(void*, UINT, void*, UINT*);
    HRESULT (STDMETHODCALLTYPE *GetFramePointerShape)(void*, UINT, void*, UINT*, void*);
    HRESULT (STDMETHODCALLTYPE *MapDesktopSurface)(void*, DXGI_MAPPED_RECT*);
    HRESULT (STDMETHODCALLTYPE *UnMapDesktopSurface)(void*);
    HRESULT (STDMETHODCALLTYPE *ReleaseFrame)(void*);
} IDXGIOutputDuplicationVtbl;

typedef struct { IDXGIOutputDuplicationVtbl *lpVtbl; } IDXGIOutputDuplication;

/* IDXGIOutput vtable */
typedef struct {
    /* IUnknown */
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void*, const GUID*, void**);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void*);
    ULONG   (STDMETHODCALLTYPE *Release)(void*);
    /* IDXGIObject */
    HRESULT (STDMETHODCALLTYPE *SetPrivateData)(void*, const GUID*, UINT, const void*);
    HRESULT (STDMETHODCALLTYPE *SetPrivateDataInterface)(void*, const GUID*, void*);
    HRESULT (STDMETHODCALLTYPE *GetPrivateData)(void*, const GUID*, UINT*, void*);
    HRESULT (STDMETHODCALLTYPE *GetParent)(void*, const GUID*, void**);
    /* IDXGIOutput */
    HRESULT (STDMETHODCALLTYPE *GetDesc)(void*, DXGI_OUTPUT_DESC*);
    HRESULT (STDMETHODCALLTYPE *GetDisplayModeList)(void*, UINT, UINT, UINT*, DXGI_MODE_DESC*);
    HRESULT (STDMETHODCALLTYPE *FindClosestMatchingMode)(void*, const DXGI_MODE_DESC*, DXGI_MODE_DESC*, void*);
    HRESULT (STDMETHODCALLTYPE *WaitForVBlank)(void*);
    HRESULT (STDMETHODCALLTYPE *TakeOwnership)(void*, void*, BOOL);
    void    (STDMETHODCALLTYPE *ReleaseOwnership)(void*);
    HRESULT (STDMETHODCALLTYPE *GetGammaControlCapabilities)(void*, void*);
    HRESULT (STDMETHODCALLTYPE *SetGammaControl)(void*, void*);
    HRESULT (STDMETHODCALLTYPE *GetGammaControl)(void*, void*);
    HRESULT (STDMETHODCALLTYPE *SetDisplaySurface)(void*, void*);
    HRESULT (STDMETHODCALLTYPE *GetDisplaySurfaceData)(void*, void*);
    HRESULT (STDMETHODCALLTYPE *GetFrameStatistics)(void*, void*);
} IDXGIOutputVtbl;

typedef struct { IDXGIOutputVtbl *lpVtbl; } IDXGIOutput;

/* IDXGIOutput1 vtable (extends IDXGIOutput) */
typedef struct {
    /* IUnknown */
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void*, const GUID*, void**);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void*);
    ULONG   (STDMETHODCALLTYPE *Release)(void*);
    /* IDXGIObject */
    HRESULT (STDMETHODCALLTYPE *SetPrivateData)(void*, const GUID*, UINT, const void*);
    HRESULT (STDMETHODCALLTYPE *SetPrivateDataInterface)(void*, const GUID*, void*);
    HRESULT (STDMETHODCALLTYPE *GetPrivateData)(void*, const GUID*, UINT*, void*);
    HRESULT (STDMETHODCALLTYPE *GetParent)(void*, const GUID*, void**);
    /* IDXGIOutput */
    HRESULT (STDMETHODCALLTYPE *GetDesc)(void*, DXGI_OUTPUT_DESC*);
    HRESULT (STDMETHODCALLTYPE *GetDisplayModeList)(void*, UINT, UINT, UINT*, DXGI_MODE_DESC*);
    HRESULT (STDMETHODCALLTYPE *FindClosestMatchingMode)(void*, const DXGI_MODE_DESC*, DXGI_MODE_DESC*, void*);
    HRESULT (STDMETHODCALLTYPE *WaitForVBlank)(void*);
    HRESULT (STDMETHODCALLTYPE *TakeOwnership)(void*, void*, BOOL);
    void    (STDMETHODCALLTYPE *ReleaseOwnership)(void*);
    HRESULT (STDMETHODCALLTYPE *GetGammaControlCapabilities)(void*, void*);
    HRESULT (STDMETHODCALLTYPE *SetGammaControl)(void*, void*);
    HRESULT (STDMETHODCALLTYPE *GetGammaControl)(void*, void*);
    HRESULT (STDMETHODCALLTYPE *SetDisplaySurface)(void*, void*);
    HRESULT (STDMETHODCALLTYPE *GetDisplaySurfaceData)(void*, void*);
    HRESULT (STDMETHODCALLTYPE *GetFrameStatistics)(void*, void*);
    /* IDXGIOutput1 */
    HRESULT (STDMETHODCALLTYPE *GetDisplayModeList1)(void*, UINT, UINT, UINT*, void*);
    HRESULT (STDMETHODCALLTYPE *FindClosestMatchingMode1)(void*, void*, void*, void*);
    HRESULT (STDMETHODCALLTYPE *GetDisplaySurfaceData1)(void*, void*);
    HRESULT (STDMETHODCALLTYPE *DuplicateOutput)(void*, void*, IDXGIOutputDuplication**);
} IDXGIOutput1Vtbl;

typedef struct { IDXGIOutput1Vtbl *lpVtbl; } IDXGIOutput1;

/* IDXGIAdapter1 vtable */
typedef struct {
    /* IUnknown */
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void*, const GUID*, void**);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void*);
    ULONG   (STDMETHODCALLTYPE *Release)(void*);
    /* IDXGIObject */
    HRESULT (STDMETHODCALLTYPE *SetPrivateData)(void*, const GUID*, UINT, const void*);
    HRESULT (STDMETHODCALLTYPE *SetPrivateDataInterface)(void*, const GUID*, void*);
    HRESULT (STDMETHODCALLTYPE *GetPrivateData)(void*, const GUID*, UINT*, void*);
    HRESULT (STDMETHODCALLTYPE *GetParent)(void*, const GUID*, void**);
    /* IDXGIAdapter */
    HRESULT (STDMETHODCALLTYPE *EnumOutputs)(void*, UINT, IDXGIOutput**);
    HRESULT (STDMETHODCALLTYPE *GetDesc)(void*, void*);
    HRESULT (STDMETHODCALLTYPE *CheckInterfaceSupport)(void*, const GUID*, void*);
    /* IDXGIAdapter1 */
    HRESULT (STDMETHODCALLTYPE *GetDesc1)(void*, void*);
} IDXGIAdapter1Vtbl;

typedef struct { IDXGIAdapter1Vtbl *lpVtbl; } IDXGIAdapter1;

/* IDXGIFactory1 vtable */
typedef struct {
    /* IUnknown */
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void*, const GUID*, void**);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void*);
    ULONG   (STDMETHODCALLTYPE *Release)(void*);
    /* IDXGIObject */
    HRESULT (STDMETHODCALLTYPE *SetPrivateData)(void*, const GUID*, UINT, const void*);
    HRESULT (STDMETHODCALLTYPE *SetPrivateDataInterface)(void*, const GUID*, void*);
    HRESULT (STDMETHODCALLTYPE *GetPrivateData)(void*, const GUID*, UINT*, void*);
    HRESULT (STDMETHODCALLTYPE *GetParent)(void*, const GUID*, void**);
    /* IDXGIFactory */
    HRESULT (STDMETHODCALLTYPE *EnumAdapters)(void*, UINT, void**);
    HRESULT (STDMETHODCALLTYPE *MakeWindowAssociation)(void*, HWND, UINT);
    HRESULT (STDMETHODCALLTYPE *GetWindowAssociation)(void*, HWND*);
    HRESULT (STDMETHODCALLTYPE *CreateSwapChain)(void*, void*, void*, void**);
    HRESULT (STDMETHODCALLTYPE *CreateSoftwareAdapter)(void*, HMODULE, void**);
    /* IDXGIFactory1 */
    HRESULT (STDMETHODCALLTYPE *EnumAdapters1)(void*, UINT, IDXGIAdapter1**);
    BOOL    (STDMETHODCALLTYPE *IsCurrent)(void*);
} IDXGIFactory1Vtbl;

typedef struct { IDXGIFactory1Vtbl *lpVtbl; } IDXGIFactory1;

/* ID3D11Device vtable (minimal — only Release + CreateTexture2D) */
typedef struct {
    /* IUnknown */
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void*, const GUID*, void**);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void*);
    ULONG   (STDMETHODCALLTYPE *Release)(void*);
    /* ID3D11Device — first method is CreateBuffer at index 3 */
    HRESULT (STDMETHODCALLTYPE *CreateBuffer)(void*, void*, void*, void**);
    HRESULT (STDMETHODCALLTYPE *CreateTexture1D)(void*, void*, void*, void**);
    HRESULT (STDMETHODCALLTYPE *CreateTexture2D)(void*, const D3D11_TEXTURE2D_DESC*, const void*, void**);
    /* ... remaining methods not needed */
} ID3D11DeviceVtbl;

typedef struct { ID3D11DeviceVtbl *lpVtbl; } ID3D11Device;

/* ID3D11DeviceContext vtable (minimal — Map, Unmap, CopyResource) */
typedef struct {
    /* IUnknown (0-2) */
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void*, const GUID*, void**);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void*);
    ULONG   (STDMETHODCALLTYPE *Release)(void*);
    /* ID3D11DeviceChild (3-6) */
    void    (STDMETHODCALLTYPE *GetDevice)(void*, void**);
    HRESULT (STDMETHODCALLTYPE *GetPrivateData)(void*, const GUID*, UINT*, void*);
    HRESULT (STDMETHODCALLTYPE *SetPrivateData)(void*, const GUID*, UINT, const void*);
    HRESULT (STDMETHODCALLTYPE *SetPrivateDataInterface)(void*, const GUID*, void*);
    /* ID3D11DeviceContext — indices 7..46 are various Set/Get/Draw methods.
       We only need CopyResource (index 47) and Map/Unmap (indices 14, 15).
       Pad with void* stubs for the indices we skip. */
    void *_pad7;  /* VSSetConstantBuffers */
    void *_pad8;  /* PSSetShaderResources */
    void *_pad9;  /* PSSetShader */
    void *_pad10; /* PSSetSamplers */
    void *_pad11; /* VSSetShader */
    void *_pad12; /* DrawIndexed */
    void *_pad13; /* Draw */
    HRESULT (STDMETHODCALLTYPE *Map)(void*, void*, UINT, UINT, UINT, D3D11_MAPPED_SUBRESOURCE*);
    void    (STDMETHODCALLTYPE *Unmap)(void*, void*, UINT);
    void *_pad16; /* PSSetConstantBuffers */
    void *_pad17; /* IASetInputLayout */
    void *_pad18; /* IASetVertexBuffers */
    void *_pad19; /* IASetIndexBuffer */
    void *_pad20; /* DrawIndexedInstanced */
    void *_pad21; /* DrawInstanced */
    void *_pad22; /* GSSetConstantBuffers */
    void *_pad23; /* GSSetShader */
    void *_pad24; /* IASetPrimitiveTopology */
    void *_pad25; /* VSSetShaderResources */
    void *_pad26; /* VSSetSamplers */
    void *_pad27; /* Begin */
    void *_pad28; /* End */
    void *_pad29; /* GetData */
    void *_pad30; /* SetPredication */
    void *_pad31; /* GSSetShaderResources */
    void *_pad32; /* GSSetSamplers */
    void *_pad33; /* OMSetRenderTargets */
    void *_pad34; /* OMSetRenderTargetsAndUnorderedAccessViews */
    void *_pad35; /* OMSetBlendState */
    void *_pad36; /* OMSetDepthStencilState */
    void *_pad37; /* SOSetTargets */
    void *_pad38; /* DrawAuto */
    void *_pad39; /* DrawIndexedInstancedIndirect */
    void *_pad40; /* DrawInstancedIndirect */
    void *_pad41; /* Dispatch */
    void *_pad42; /* DispatchIndirect */
    void *_pad43; /* RSSetState */
    void *_pad44; /* RSSetViewports */
    void *_pad45; /* RSSetScissorRects */
    void    (STDMETHODCALLTYPE *CopySubresourceRegion)(void*, void*, UINT, UINT, UINT, UINT, void*, UINT, void*);
    void    (STDMETHODCALLTYPE *CopyResource)(void*, void*, void*);
} ID3D11DeviceContextVtbl;

typedef struct { ID3D11DeviceContextVtbl *lpVtbl; } ID3D11DeviceContext;

/* ID3D11Texture2D vtable (minimal — just IUnknown + GetDesc) */
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void*, const GUID*, void**);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void*);
    ULONG   (STDMETHODCALLTYPE *Release)(void*);
    /* ID3D11DeviceChild */
    void    (STDMETHODCALLTYPE *GetDevice)(void*, void**);
    HRESULT (STDMETHODCALLTYPE *GetPrivateData)(void*, const GUID*, UINT*, void*);
    HRESULT (STDMETHODCALLTYPE *SetPrivateData)(void*, const GUID*, UINT, const void*);
    HRESULT (STDMETHODCALLTYPE *SetPrivateDataInterface)(void*, const GUID*, void*);
    /* ID3D11Resource */
    void    (STDMETHODCALLTYPE *GetType)(void*, UINT*);
    void    (STDMETHODCALLTYPE *SetEvictionPriority)(void*, UINT);
    UINT    (STDMETHODCALLTYPE *GetEvictionPriority)(void*);
    /* ID3D11Texture2D */
    void    (STDMETHODCALLTYPE *GetDesc)(void*, D3D11_TEXTURE2D_DESC*);
} ID3D11Texture2DVtbl;

typedef struct { ID3D11Texture2DVtbl *lpVtbl; } ID3D11Texture2D;

/* ── DXGI_FORMAT constants ────────────────────────────────────────── */

#define DXGI_FORMAT_B8G8R8A8_UNORM  87
#define DXGI_FORMAT_R8G8B8A8_UNORM  28

/* D3D11 constants */
#define D3D11_USAGE_STAGING       3
#define D3D11_CPU_ACCESS_READ     0x20000
#define D3D11_MAP_READ            1

/* DXGI error codes */
#define DXGI_ERROR_WAIT_TIMEOUT          ((HRESULT)0x887A0027L)
#define DXGI_ERROR_ACCESS_LOST           ((HRESULT)0x887A0026L)
#define DXGI_ERROR_DEVICE_REMOVED        ((HRESULT)0x887A0005L)
#define DXGI_ERROR_DEVICE_RESET          ((HRESULT)0x887A0007L)

/* D3D_DRIVER_TYPE */
#define D3D_DRIVER_TYPE_UNKNOWN   0
#define D3D_DRIVER_TYPE_HARDWARE  1

/* D3D_FEATURE_LEVEL */
#define D3D_FEATURE_LEVEL_11_0   0xb000

/* ── Function pointer types for dynamic loading ──────────────────── */

typedef HRESULT (WINAPI *PFN_CreateDXGIFactory1)(const GUID*, void**);
typedef HRESULT (WINAPI *PFN_D3D11CreateDevice)(
    void* pAdapter, UINT DriverType, HMODULE Software, UINT Flags,
    const UINT* pFeatureLevels, UINT FeatureLevels, UINT SDKVersion,
    ID3D11Device** ppDevice, UINT* pFeatureLevel, ID3D11DeviceContext** ppImmediateContext);

/* ── Context structure ────────────────────────────────────────────── */

struct dxgi_ctx {
    HMODULE                     d3d11_dll;
    HMODULE                     dxgi_dll;
    ID3D11Device               *device;
    ID3D11DeviceContext        *context;
    IDXGIOutputDuplication     *duplication;
    ID3D11Texture2D            *staging;
    int                         width;
    int                         height;
    UINT                        format;  /* DXGI_FORMAT of the desktop */
    /* RGB pixel buffer (width * height * 3) */
    uint8_t                    *rgb_pixels;
    size_t                      rgb_cap;
    /* Dirty rects buffer */
    RECT                       *dirty_rects;
    int                         dirty_rects_cap;
    int                         logged_init;
    int                         staging_mapped; /* nonzero if staging is mapped (for release) */
};

/* ── Logging ───────────────────────────────────────────────────────── */

#ifdef _DEBUG
static void dxgi_log(const char *fmt, ...) {
    char buf[512];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    OutputDebugStringA(buf);
    printf("%s", buf);
    fflush(stdout);
}
#define DXGI_LOG(...) dxgi_log(__VA_ARGS__)
#else
#define DXGI_LOG(...) ((void)0)
#endif

/* ── Initialization ───────────────────────────────────────────────── */

dxgi_ctx_t *dxgi_init(void) {
    dxgi_ctx_t *ctx = (dxgi_ctx_t *)calloc(1, sizeof(dxgi_ctx_t));
    if (!ctx) return NULL;

    /* Dynamic load */
    {
        char dxgi_name[16], d3d11_name[16];
        obf_decrypt_to(OBF_DXGI_DLL, dxgi_name, sizeof(dxgi_name));
        obf_decrypt_to(OBF_D3D11_DLL, d3d11_name, sizeof(d3d11_name));
        ctx->dxgi_dll = LoadLibraryA(dxgi_name);
        ctx->d3d11_dll = LoadLibraryA(d3d11_name);
        obf_wipe(dxgi_name, sizeof(dxgi_name));
        obf_wipe(d3d11_name, sizeof(d3d11_name));
    }
    if (!ctx->dxgi_dll || !ctx->d3d11_dll) {
        DXGI_LOG("[DXGI] Failed to load DLLs\n");
        goto fail;
    }

    /* Build API name at runtime to avoid plaintext */
    char _cdxgi[20];
    memcpy(_cdxgi, "Create", 6);
    _cdxgi[6]='D'; _cdxgi[7]='X'; _cdxgi[8]='G'; _cdxgi[9]='I';
    memcpy(_cdxgi+10, "Factory1", 9);
    PFN_CreateDXGIFactory1 pfnCreateFactory =
        (PFN_CreateDXGIFactory1)GetProcAddress(ctx->dxgi_dll, _cdxgi);
    SecureZeroMemory(_cdxgi, sizeof(_cdxgi));
    PFN_D3D11CreateDevice pfnCreateDevice =
        (PFN_D3D11CreateDevice)GetProcAddress(ctx->d3d11_dll, "D3D11CreateDevice");

    if (!pfnCreateFactory || !pfnCreateDevice) {
        DXGI_LOG("[DXGI] Failed to get proc addresses\n");
        goto fail;
    }

    /* Create DXGI Factory */
    IDXGIFactory1 *factory = NULL;
    HRESULT hr = pfnCreateFactory(&IID_IDXGIFactory1_local, (void **)&factory);
    if (FAILED(hr)) {
        DXGI_LOG("[DXGI] CreateDXGIFactory1 failed: 0x%08lx\n", hr);
        goto fail;
    }

    /* Enumerate adapters, find first with an output */
    IDXGIAdapter1 *adapter = NULL;
    IDXGIOutput *output = NULL;
    for (UINT ai = 0; factory->lpVtbl->EnumAdapters1(factory, ai, &adapter) == S_OK; ai++) {
        hr = adapter->lpVtbl->EnumOutputs(adapter, 0, &output);
        if (hr == S_OK && output) break;
        adapter->lpVtbl->Release(adapter);
        adapter = NULL;
    }

    if (!adapter || !output) {
        DXGI_LOG("[DXGI] No adapter with output found\n");
        factory->lpVtbl->Release(factory);
        goto fail;
    }

    /* Get output desc for dimensions */
    DXGI_OUTPUT_DESC out_desc;
    output->lpVtbl->GetDesc(output, &out_desc);
    ctx->width = out_desc.DesktopCoordinates.right - out_desc.DesktopCoordinates.left;
    ctx->height = out_desc.DesktopCoordinates.bottom - out_desc.DesktopCoordinates.top;

    /* Create D3D11 device */
    UINT feature_level = D3D_FEATURE_LEVEL_11_0;
    UINT out_feature_level = 0;
    hr = pfnCreateDevice(
        (void *)adapter,
        D3D_DRIVER_TYPE_UNKNOWN, /* Must use UNKNOWN when specifying adapter */
        NULL,
        0,          /* Flags */
        &feature_level, 1,
        7,          /* D3D11_SDK_VERSION */
        &ctx->device,
        &out_feature_level,
        &ctx->context
    );

    if (FAILED(hr)) {
        DXGI_LOG("[DXGI] D3D11CreateDevice failed: 0x%08lx\n", hr);
        output->lpVtbl->Release(output);
        adapter->lpVtbl->Release(adapter);
        factory->lpVtbl->Release(factory);
        goto fail;
    }

    /* QI for IDXGIOutput1 */
    IDXGIOutput1 *output1 = NULL;
    hr = output->lpVtbl->QueryInterface(output, &IID_IDXGIOutput1_local, (void **)&output1);
    output->lpVtbl->Release(output);
    adapter->lpVtbl->Release(adapter);
    factory->lpVtbl->Release(factory);

    if (FAILED(hr) || !output1) {
        DXGI_LOG("[DXGI] QueryInterface for IDXGIOutput1 failed: 0x%08lx\n", hr);
        goto fail;
    }

    /* Duplicate output */
    hr = output1->lpVtbl->DuplicateOutput(output1, (void *)ctx->device, &ctx->duplication);
    output1->lpVtbl->Release(output1);

    if (FAILED(hr)) {
        DXGI_LOG("[DXGI] DuplicateOutput failed: 0x%08lx\n", hr);
        goto fail;
    }

    /* Get duplication desc to confirm format */
    DXGI_OUTDUPL_DESC dup_desc;
    ctx->duplication->lpVtbl->GetDesc(ctx->duplication, &dup_desc);
    ctx->format = dup_desc.ModeDesc.Format;
    ctx->width = dup_desc.ModeDesc.Width;
    ctx->height = dup_desc.ModeDesc.Height;

    /* Create staging texture for CPU readback */
    D3D11_TEXTURE2D_DESC tex_desc;
    memset(&tex_desc, 0, sizeof(tex_desc));
    tex_desc.Width = ctx->width;
    tex_desc.Height = ctx->height;
    tex_desc.MipLevels = 1;
    tex_desc.ArraySize = 1;
    tex_desc.Format = ctx->format;
    tex_desc.SampleDesc.Count = 1;
    tex_desc.SampleDesc.Quality = 0;
    tex_desc.Usage = D3D11_USAGE_STAGING;
    tex_desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;

    hr = ctx->device->lpVtbl->CreateTexture2D(ctx->device, &tex_desc, NULL, (void **)&ctx->staging);
    if (FAILED(hr)) {
        DXGI_LOG("[DXGI] CreateTexture2D (staging) failed: 0x%08lx\n", hr);
        goto fail;
    }

    /* Allocate RGB pixel buffer */
    ctx->rgb_cap = (size_t)ctx->width * ctx->height * 3;
    ctx->rgb_pixels = (uint8_t *)malloc(ctx->rgb_cap);
    if (!ctx->rgb_pixels) goto fail;

    /* Allocate dirty rects buffer */
    ctx->dirty_rects_cap = 64;
    ctx->dirty_rects = (RECT *)malloc(sizeof(RECT) * ctx->dirty_rects_cap);
    if (!ctx->dirty_rects) goto fail;

    DXGI_LOG("[DXGI] Initialized: %dx%d format=%u\n", ctx->width, ctx->height, ctx->format);
    return ctx;

fail:
    dxgi_cleanup(ctx);
    return NULL;
}

/* ── Capture ──────────────────────────────────────────────────────── */

int dxgi_capture(dxgi_ctx_t *ctx, uint8_t **pixels, int *width, int *height,
                 RECT **dirty_rects, int *num_dirty) {
    if (!ctx || !ctx->duplication) return -1;

    DXGI_OUTDUPL_FRAME_INFO frame_info;
    void *desktop_resource = NULL;

    HRESULT hr = ctx->duplication->lpVtbl->AcquireNextFrame(
        ctx->duplication, 50, &frame_info, &desktop_resource);

    if (hr == DXGI_ERROR_WAIT_TIMEOUT) {
        /* No new frame — screen unchanged */
        return 1;
    }

    if (hr == DXGI_ERROR_ACCESS_LOST ||
        hr == DXGI_ERROR_DEVICE_REMOVED ||
        hr == DXGI_ERROR_DEVICE_RESET) {
        DXGI_LOG("[DXGI] ACCESS_LOST/DEVICE_REMOVED: 0x%08lx\n", hr);
        return -1;
    }

    if (FAILED(hr)) {
        DXGI_LOG("[DXGI] AcquireNextFrame failed: 0x%08lx\n", hr);
        return -1;
    }

    /* Get dirty rects */
    int got_dirty = 0;
    if (frame_info.TotalMetadataBufferSize > 0) {
        UINT dirty_size = ctx->dirty_rects_cap * sizeof(RECT);
        hr = ctx->duplication->lpVtbl->GetFrameDirtyRects(
            ctx->duplication, dirty_size, ctx->dirty_rects, &dirty_size);

        if (hr == HRESULT_FROM_WIN32(ERROR_MORE_DATA)) {
            /* Need bigger buffer */
            int new_cap = (int)(dirty_size / sizeof(RECT)) + 1;
            RECT *new_buf = (RECT *)realloc(ctx->dirty_rects, sizeof(RECT) * new_cap);
            if (new_buf) {
                ctx->dirty_rects = new_buf;
                ctx->dirty_rects_cap = new_cap;
                dirty_size = new_cap * sizeof(RECT);
                hr = ctx->duplication->lpVtbl->GetFrameDirtyRects(
                    ctx->duplication, dirty_size, ctx->dirty_rects, &dirty_size);
            }
        }

        if (SUCCEEDED(hr)) {
            *num_dirty = (int)(dirty_size / sizeof(RECT));
            *dirty_rects = ctx->dirty_rects;
            got_dirty = 1;
        }
    }

    if (!got_dirty) {
        /* No metadata or failed — mark entire screen dirty */
        ctx->dirty_rects[0].left = 0;
        ctx->dirty_rects[0].top = 0;
        ctx->dirty_rects[0].right = ctx->width;
        ctx->dirty_rects[0].bottom = ctx->height;
        *num_dirty = 1;
        *dirty_rects = ctx->dirty_rects;
    }

    /* QI desktop resource for ID3D11Texture2D */
    ID3D11Texture2D *desktop_tex = NULL;
    hr = ((IUnknownVtbl *)*(void **)desktop_resource)->QueryInterface(
        desktop_resource, &IID_ID3D11Texture2D_local, (void **)&desktop_tex);

    if (FAILED(hr) || !desktop_tex) {
        DXGI_LOG("[DXGI] QI for ID3D11Texture2D failed: 0x%08lx\n", hr);
        ((IUnknownVtbl *)*(void **)desktop_resource)->Release(desktop_resource);
        ctx->duplication->lpVtbl->ReleaseFrame(ctx->duplication);
        return -1;
    }

    /* Copy to staging texture */
    ctx->context->lpVtbl->CopyResource(ctx->context, (void *)ctx->staging, (void *)desktop_tex);
    desktop_tex->lpVtbl->Release(desktop_tex);
    ((IUnknownVtbl *)*(void **)desktop_resource)->Release(desktop_resource);

    /* Map staging texture for CPU read */
    D3D11_MAPPED_SUBRESOURCE mapped;
    hr = ctx->context->lpVtbl->Map(ctx->context, (void *)ctx->staging, 0, D3D11_MAP_READ, 0, &mapped);
    if (FAILED(hr)) {
        DXGI_LOG("[DXGI] Map failed: 0x%08lx\n", hr);
        ctx->duplication->lpVtbl->ReleaseFrame(ctx->duplication);
        return -1;
    }

    /* Convert BGRA -> RGB (tightly packed) */
    int w = ctx->width;
    int h = ctx->height;
    size_t needed = (size_t)w * h * 3;
    if (ctx->rgb_cap < needed) {
        uint8_t *new_buf = (uint8_t *)realloc(ctx->rgb_pixels, needed);
        if (!new_buf) {
            ctx->context->lpVtbl->Unmap(ctx->context, (void *)ctx->staging, 0);
            ctx->duplication->lpVtbl->ReleaseFrame(ctx->duplication);
            return -1;
        }
        ctx->rgb_pixels = new_buf;
        ctx->rgb_cap = needed;
    }

    const uint8_t *src = (const uint8_t *)mapped.pData;
    uint8_t *dst = ctx->rgb_pixels;
    for (int y = 0; y < h; y++) {
        const uint8_t *srow = src + y * mapped.RowPitch;
        uint8_t *drow = dst + y * w * 3;
        for (int x = 0; x < w; x++) {
            drow[x * 3]     = srow[x * 4 + 2]; /* R (from BGRA) */
            drow[x * 3 + 1] = srow[x * 4 + 1]; /* G */
            drow[x * 3 + 2] = srow[x * 4];     /* B */
        }
    }

    ctx->context->lpVtbl->Unmap(ctx->context, (void *)ctx->staging, 0);

    /* Don't release frame here — caller must call dxgi_release_frame() */
    *pixels = ctx->rgb_pixels;
    *width = w;
    *height = h;

    return 0;
}

/* ── Mapped capture (zero-copy: returns raw BGRA, no RGB conversion) ─ */

int dxgi_capture_mapped(dxgi_ctx_t *ctx, const uint8_t **bgra_data,
                        int *row_pitch, int *width, int *height,
                        RECT **dirty_rects, int *num_dirty) {
    if (!ctx || !ctx->duplication) return -1;

    DXGI_OUTDUPL_FRAME_INFO frame_info;
    void *desktop_resource = NULL;

    HRESULT hr = ctx->duplication->lpVtbl->AcquireNextFrame(
        ctx->duplication, 50, &frame_info, &desktop_resource);

    if (hr == DXGI_ERROR_WAIT_TIMEOUT) return 1;

    if (hr == DXGI_ERROR_ACCESS_LOST ||
        hr == DXGI_ERROR_DEVICE_REMOVED ||
        hr == DXGI_ERROR_DEVICE_RESET) {
        DXGI_LOG("[DXGI] ACCESS_LOST/DEVICE_REMOVED: 0x%08lx\n", hr);
        return -1;
    }

    if (FAILED(hr)) {
        DXGI_LOG("[DXGI] AcquireNextFrame failed: 0x%08lx\n", hr);
        return -1;
    }

    /* Get dirty rects */
    int got_dirty = 0;
    if (frame_info.TotalMetadataBufferSize > 0) {
        UINT dirty_size = ctx->dirty_rects_cap * sizeof(RECT);
        hr = ctx->duplication->lpVtbl->GetFrameDirtyRects(
            ctx->duplication, dirty_size, ctx->dirty_rects, &dirty_size);

        if (hr == HRESULT_FROM_WIN32(ERROR_MORE_DATA)) {
            int new_cap = (int)(dirty_size / sizeof(RECT)) + 1;
            RECT *new_buf = (RECT *)realloc(ctx->dirty_rects, sizeof(RECT) * new_cap);
            if (new_buf) {
                ctx->dirty_rects = new_buf;
                ctx->dirty_rects_cap = new_cap;
                dirty_size = new_cap * sizeof(RECT);
                hr = ctx->duplication->lpVtbl->GetFrameDirtyRects(
                    ctx->duplication, dirty_size, ctx->dirty_rects, &dirty_size);
            }
        }

        if (SUCCEEDED(hr)) {
            *num_dirty = (int)(dirty_size / sizeof(RECT));
            *dirty_rects = ctx->dirty_rects;
            got_dirty = 1;
        }
    }

    if (!got_dirty) {
        ctx->dirty_rects[0].left = 0;
        ctx->dirty_rects[0].top = 0;
        ctx->dirty_rects[0].right = ctx->width;
        ctx->dirty_rects[0].bottom = ctx->height;
        *num_dirty = 1;
        *dirty_rects = ctx->dirty_rects;
    }

    /* QI desktop resource for ID3D11Texture2D */
    ID3D11Texture2D *desktop_tex = NULL;
    hr = ((IUnknownVtbl *)*(void **)desktop_resource)->QueryInterface(
        desktop_resource, &IID_ID3D11Texture2D_local, (void **)&desktop_tex);

    if (FAILED(hr) || !desktop_tex) {
        DXGI_LOG("[DXGI] QI for ID3D11Texture2D failed: 0x%08lx\n", hr);
        ((IUnknownVtbl *)*(void **)desktop_resource)->Release(desktop_resource);
        ctx->duplication->lpVtbl->ReleaseFrame(ctx->duplication);
        return -1;
    }

    /* Copy to staging texture */
    ctx->context->lpVtbl->CopyResource(ctx->context, (void *)ctx->staging, (void *)desktop_tex);
    desktop_tex->lpVtbl->Release(desktop_tex);
    ((IUnknownVtbl *)*(void **)desktop_resource)->Release(desktop_resource);

    /* Map staging texture for CPU read — return BGRA pointer directly */
    D3D11_MAPPED_SUBRESOURCE mapped;
    hr = ctx->context->lpVtbl->Map(ctx->context, (void *)ctx->staging, 0, D3D11_MAP_READ, 0, &mapped);
    if (FAILED(hr)) {
        DXGI_LOG("[DXGI] Map failed: 0x%08lx\n", hr);
        ctx->duplication->lpVtbl->ReleaseFrame(ctx->duplication);
        return -1;
    }

    *bgra_data = (const uint8_t *)mapped.pData;
    *row_pitch = (int)mapped.RowPitch;
    *width = ctx->width;
    *height = ctx->height;
    ctx->staging_mapped = 1;

    /* NOTE: caller must call dxgi_release_frame() which will Unmap + ReleaseFrame */
    return 0;
}

/* ── Release frame ────────────────────────────────────────────────── */

void dxgi_release_frame(dxgi_ctx_t *ctx) {
    if (ctx && ctx->duplication) {
        if (ctx->staging_mapped) {
            ctx->context->lpVtbl->Unmap(ctx->context, (void *)ctx->staging, 0);
            ctx->staging_mapped = 0;
        }
        ctx->duplication->lpVtbl->ReleaseFrame(ctx->duplication);
    }
}

/* ── Cleanup ──────────────────────────────────────────────────────── */

void dxgi_cleanup(dxgi_ctx_t *ctx) {
    if (!ctx) return;

    /* Unmap staging texture if still mapped (e.g. cleanup during error recovery) */
    if (ctx->staging_mapped && ctx->context && ctx->staging) {
        ctx->context->lpVtbl->Unmap(ctx->context, (void *)ctx->staging, 0);
        ctx->staging_mapped = 0;
    }

    if (ctx->staging)     ctx->staging->lpVtbl->Release(ctx->staging);
    if (ctx->duplication) ctx->duplication->lpVtbl->Release(ctx->duplication);
    if (ctx->context)     ctx->context->lpVtbl->Release(ctx->context);
    if (ctx->device)      ctx->device->lpVtbl->Release(ctx->device);

    free(ctx->rgb_pixels);
    free(ctx->dirty_rects);

    if (ctx->d3d11_dll) FreeLibrary(ctx->d3d11_dll);
    if (ctx->dxgi_dll)  FreeLibrary(ctx->dxgi_dll);

    free(ctx);
}

#endif /* _WIN32 */

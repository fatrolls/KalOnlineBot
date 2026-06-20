#include <stdio.h>
#include <windows.h>
#include <winioctl.h>
#include <algorithm>
#include "XorString.h"

#define IOCTL_SET_PRECEDENCE    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_GET_PRECEDENCE    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SET_FILTER        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_GET_FILTER        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x808, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_SET_EVENT         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x810, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_WRITE             CTL_CODE(FILE_DEVICE_UNKNOWN, 0x820, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_READ              CTL_CODE(FILE_DEVICE_UNKNOWN, 0x840, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_GET_HARDWARE_ID   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x880, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define INTERCEPTION_MAX_KEYBOARD 10

#define INTERCEPTION_MAX_MOUSE 10

#define INTERCEPTION_MAX_DEVICE ((INTERCEPTION_MAX_KEYBOARD) + (INTERCEPTION_MAX_MOUSE))

#define INTERCEPTION_KEYBOARD(index) ((index) + 1)

#define INTERCEPTION_MOUSE(index) ((INTERCEPTION_MAX_KEYBOARD) + (index) + 1)

typedef void* InterceptionContext;

typedef int InterceptionDevice;

typedef int InterceptionPrecedence;

typedef unsigned short InterceptionFilter;

typedef int (*InterceptionPredicate)(InterceptionDevice device);

enum InterceptionKeyState
{
    INTERCEPTION_KEY_DOWN = 0x00,
    INTERCEPTION_KEY_UP = 0x01,
    INTERCEPTION_KEY_E0 = 0x02,
    INTERCEPTION_KEY_E1 = 0x04,
    INTERCEPTION_KEY_TERMSRV_SET_LED = 0x08,
    INTERCEPTION_KEY_TERMSRV_SHADOW = 0x10,
    INTERCEPTION_KEY_TERMSRV_VKPACKET = 0x20
};

enum InterceptionFilterKeyState
{
    INTERCEPTION_FILTER_KEY_NONE = 0x0000,
    INTERCEPTION_FILTER_KEY_ALL = 0xFFFF,
    INTERCEPTION_FILTER_KEY_DOWN = INTERCEPTION_KEY_UP,
    INTERCEPTION_FILTER_KEY_UP = INTERCEPTION_KEY_UP << 1,
    INTERCEPTION_FILTER_KEY_E0 = INTERCEPTION_KEY_E0 << 1,
    INTERCEPTION_FILTER_KEY_E1 = INTERCEPTION_KEY_E1 << 1,
    INTERCEPTION_FILTER_KEY_TERMSRV_SET_LED = INTERCEPTION_KEY_TERMSRV_SET_LED << 1,
    INTERCEPTION_FILTER_KEY_TERMSRV_SHADOW = INTERCEPTION_KEY_TERMSRV_SHADOW << 1,
    INTERCEPTION_FILTER_KEY_TERMSRV_VKPACKET = INTERCEPTION_KEY_TERMSRV_VKPACKET << 1
};

enum InterceptionMouseState
{
    INTERCEPTION_MOUSE_LEFT_BUTTON_DOWN = 0x001,
    INTERCEPTION_MOUSE_LEFT_BUTTON_UP = 0x002,
    INTERCEPTION_MOUSE_RIGHT_BUTTON_DOWN = 0x004,
    INTERCEPTION_MOUSE_RIGHT_BUTTON_UP = 0x008,
    INTERCEPTION_MOUSE_MIDDLE_BUTTON_DOWN = 0x010,
    INTERCEPTION_MOUSE_MIDDLE_BUTTON_UP = 0x020,

    INTERCEPTION_MOUSE_BUTTON_1_DOWN = INTERCEPTION_MOUSE_LEFT_BUTTON_DOWN,
    INTERCEPTION_MOUSE_BUTTON_1_UP = INTERCEPTION_MOUSE_LEFT_BUTTON_UP,
    INTERCEPTION_MOUSE_BUTTON_2_DOWN = INTERCEPTION_MOUSE_RIGHT_BUTTON_DOWN,
    INTERCEPTION_MOUSE_BUTTON_2_UP = INTERCEPTION_MOUSE_RIGHT_BUTTON_UP,
    INTERCEPTION_MOUSE_BUTTON_3_DOWN = INTERCEPTION_MOUSE_MIDDLE_BUTTON_DOWN,
    INTERCEPTION_MOUSE_BUTTON_3_UP = INTERCEPTION_MOUSE_MIDDLE_BUTTON_UP,

    INTERCEPTION_MOUSE_BUTTON_4_DOWN = 0x040,
    INTERCEPTION_MOUSE_BUTTON_4_UP = 0x080,
    INTERCEPTION_MOUSE_BUTTON_5_DOWN = 0x100,
    INTERCEPTION_MOUSE_BUTTON_5_UP = 0x200,

    INTERCEPTION_MOUSE_WHEEL = 0x400,
    INTERCEPTION_MOUSE_HWHEEL = 0x800
};

enum InterceptionFilterMouseState
{
    INTERCEPTION_FILTER_MOUSE_NONE = 0x0000,
    INTERCEPTION_FILTER_MOUSE_ALL = 0xFFFF,

    INTERCEPTION_FILTER_MOUSE_LEFT_BUTTON_DOWN = INTERCEPTION_MOUSE_LEFT_BUTTON_DOWN,
    INTERCEPTION_FILTER_MOUSE_LEFT_BUTTON_UP = INTERCEPTION_MOUSE_LEFT_BUTTON_UP,
    INTERCEPTION_FILTER_MOUSE_RIGHT_BUTTON_DOWN = INTERCEPTION_MOUSE_RIGHT_BUTTON_DOWN,
    INTERCEPTION_FILTER_MOUSE_RIGHT_BUTTON_UP = INTERCEPTION_MOUSE_RIGHT_BUTTON_UP,
    INTERCEPTION_FILTER_MOUSE_MIDDLE_BUTTON_DOWN = INTERCEPTION_MOUSE_MIDDLE_BUTTON_DOWN,
    INTERCEPTION_FILTER_MOUSE_MIDDLE_BUTTON_UP = INTERCEPTION_MOUSE_MIDDLE_BUTTON_UP,

    INTERCEPTION_FILTER_MOUSE_BUTTON_1_DOWN = INTERCEPTION_MOUSE_BUTTON_1_DOWN,
    INTERCEPTION_FILTER_MOUSE_BUTTON_1_UP = INTERCEPTION_MOUSE_BUTTON_1_UP,
    INTERCEPTION_FILTER_MOUSE_BUTTON_2_DOWN = INTERCEPTION_MOUSE_BUTTON_2_DOWN,
    INTERCEPTION_FILTER_MOUSE_BUTTON_2_UP = INTERCEPTION_MOUSE_BUTTON_2_UP,
    INTERCEPTION_FILTER_MOUSE_BUTTON_3_DOWN = INTERCEPTION_MOUSE_BUTTON_3_DOWN,
    INTERCEPTION_FILTER_MOUSE_BUTTON_3_UP = INTERCEPTION_MOUSE_BUTTON_3_UP,

    INTERCEPTION_FILTER_MOUSE_BUTTON_4_DOWN = INTERCEPTION_MOUSE_BUTTON_4_DOWN,
    INTERCEPTION_FILTER_MOUSE_BUTTON_4_UP = INTERCEPTION_MOUSE_BUTTON_4_UP,
    INTERCEPTION_FILTER_MOUSE_BUTTON_5_DOWN = INTERCEPTION_MOUSE_BUTTON_5_DOWN,
    INTERCEPTION_FILTER_MOUSE_BUTTON_5_UP = INTERCEPTION_MOUSE_BUTTON_5_UP,

    INTERCEPTION_FILTER_MOUSE_WHEEL = INTERCEPTION_MOUSE_WHEEL,
    INTERCEPTION_FILTER_MOUSE_HWHEEL = INTERCEPTION_MOUSE_HWHEEL,

    INTERCEPTION_FILTER_MOUSE_MOVE = 0x1000
};

enum InterceptionMouseFlag
{
    INTERCEPTION_MOUSE_MOVE_RELATIVE = 0x000,
    INTERCEPTION_MOUSE_MOVE_ABSOLUTE = 0x001,
    INTERCEPTION_MOUSE_VIRTUAL_DESKTOP = 0x002,
    INTERCEPTION_MOUSE_ATTRIBUTES_CHANGED = 0x004,
    INTERCEPTION_MOUSE_MOVE_NOCOALESCE = 0x008,
    INTERCEPTION_MOUSE_TERMSRV_SRC_SHADOW = 0x100
};

typedef struct
{
    unsigned short state;
    unsigned short flags;
    short rolling;
    int x;
    int y;
    unsigned int information;
} InterceptionMouseStroke;

typedef struct
{
    unsigned short code;
    unsigned short state;
    unsigned int information;
} InterceptionKeyStroke;

typedef char InterceptionStroke[sizeof(InterceptionMouseStroke)];

typedef struct _KEYBOARD_INPUT_DATA
{
    USHORT UnitId;
    USHORT MakeCode;
    USHORT Flags;
    USHORT Reserved;
    ULONG  ExtraInformation;
} KEYBOARD_INPUT_DATA, * PKEYBOARD_INPUT_DATA;

typedef struct _MOUSE_INPUT_DATA
{
    USHORT UnitId;
    USHORT Flags;
    USHORT ButtonFlags;
    USHORT ButtonData;
    ULONG  RawButtons;
    LONG   LastX;
    LONG   LastY;
    ULONG  ExtraInformation;
} MOUSE_INPUT_DATA, * PMOUSE_INPUT_DATA;

typedef struct
{
    void* handle;
    void* unempty;
} *InterceptionDeviceArray;

InterceptionContext interception_create_context(void);
void interception_destroy_context(InterceptionContext context);
InterceptionPrecedence interception_get_precedence(InterceptionContext context, InterceptionDevice device);
void interception_set_precedence(InterceptionContext context, InterceptionDevice device, InterceptionPrecedence precedence);
InterceptionFilter interception_get_filter(InterceptionContext context, InterceptionDevice device);
void interception_set_filter(InterceptionContext context, InterceptionPredicate interception_predicate, InterceptionFilter filter);
InterceptionDevice interception_wait(InterceptionContext context);
InterceptionDevice interception_wait_with_timeout(InterceptionContext context, unsigned long milliseconds);
int interception_send(InterceptionContext context, InterceptionDevice device, const InterceptionStroke* stroke, unsigned int nstroke);
int interception_receive(InterceptionContext context, InterceptionDevice device, InterceptionStroke* stroke, unsigned int nstroke);
unsigned int interception_get_hardware_id(InterceptionContext context, InterceptionDevice device, void* hardware_id_buffer, unsigned int buffer_size);
int interception_is_invalid(InterceptionDevice device);
int interception_is_keyboard(InterceptionDevice device);
int interception_is_mouse(InterceptionDevice device);

struct ScanResult
{
    WORD scanCode;     // Set 1 scan code
    bool extended;     // requires E0 flag
};

ScanResult VkToScanCode(UINT vk)
{
    ScanResult result{};

    UINT sc = MapVirtualKey(vk, MAPVK_VK_TO_VSC_EX);

    result.scanCode = static_cast<WORD>(sc & 0xFF);
    result.extended = (sc & 0x100) != 0;

    return result;
}

const char* KeyToString(WORD vk)
{
    // Letters A-Z
    if (vk >= _XORC_('a') && vk <= _XORC_('z'))
    {
        static char c[2] = { 0,0 };
        c[0] = static_cast<char>(vk);
        return c;
    }

    // Letters A-Z
    if (vk >= _XORC_('A') && vk <= _XORC_('Z'))
    {
        static char c[2] = { 0,0 };
        c[0] = static_cast<char>(vk);
        return c;
    }

    // Digits 0-9
    if (vk >= _XORC_('0') && vk <= _XORC_('9'))
    {
        static char c[2] = { 0,0 };
        c[0] = static_cast<char>(vk);
        return c;
    }

    // Special VK keys
    switch (vk)
    {
    case VK_LEFT:      return _XOR_("Left");
    case VK_RIGHT:     return _XOR_("Right");
    case VK_UP:        return _XOR_("Up");
    case VK_DOWN:      return _XOR_("Down");
    case VK_RETURN:    return _XOR_("Enter");
    case VK_SPACE:     return _XOR_("Space");
    case VK_TAB:       return _XOR_("Tab");
    case VK_ESCAPE:    return _XOR_("Esc");
    case VK_BACK:      return _XOR_("Backspace");
    case VK_SHIFT:     return _XOR_("Shift");
    case VK_CONTROL:   return _XOR_("Ctrl");
    case VK_MENU:      return _XOR_("Alt");
    case VK_CAPITAL:   return _XOR_("CapsLock");
    case VK_PRIOR:     return _XOR_("PageUp");
    case VK_NEXT:      return _XOR_("PageDown");
    case VK_END:       return _XOR_("End");
    case VK_HOME:      return _XOR_("Home");
    case VK_INSERT:    return _XOR_("Insert");
    case VK_DELETE:    return _XOR_("Delete");
    case VK_F1:        return _XOR_("F1");
    case VK_F2:        return _XOR_("F2");
    case VK_F3:        return _XOR_("F3");
    case VK_F4:        return _XOR_("F4");
    case VK_F5:        return _XOR_("F5");
    case VK_F6:        return _XOR_("F6");
    case VK_F7:        return _XOR_("F7");
    case VK_F8:        return _XOR_("F8");
    case VK_F9:        return _XOR_("F9");
    case VK_F10:       return _XOR_("F10");
    case VK_F11:       return _XOR_("F11");
    case VK_F12:       return _XOR_("F12");
    default:          break;
    }

    // If key is printable, convert via MapVirtualKey
    UINT sc = MapVirtualKey(vk, MAPVK_VK_TO_CHAR);
    if (sc != 0)
    {
        static char c[2] = { 0,0 };
        c[0] = static_cast<char>(sc);
        return c;
    }

    return _XOR_("UNKNOWN");
}

ScanResult KeyScanConverter(const char* key)
{
    if (!key)
        return {};

    std::string k(key);

    // convert to lowercase safely
    std::transform(k.begin(), k.end(), k.begin(),
        [](unsigned char c) { return std::tolower(c); });

    // ===== Single Letter (a-z) =====
    if (k.length() == 1 && k[0] >= 'a' && k[0] <= 'z')
        return VkToScanCode(static_cast<UINT>(toupper(k[0])));

    // ===== Single Digit (0-9) =====
    if (k.length() == 1 && k[0] >= '0' && k[0] <= '9')
        return VkToScanCode(static_cast<UINT>(k[0]));

    // ===== Named Keys =====
    if (k == _XOR_("left"))       return VkToScanCode(VK_LEFT);
    if (k == _XOR_("right"))      return VkToScanCode(VK_RIGHT);
    if (k == _XOR_("up") )        return VkToScanCode(VK_UP);
    if (k == _XOR_("down"))       return VkToScanCode(VK_DOWN);
    if (k == _XOR_("enter"))      return VkToScanCode(VK_RETURN);
    if (k == _XOR_("space") || k == _XOR_("spacebar"))
        return VkToScanCode(VK_SPACE);
    if (k == _XOR_("tab"))        return VkToScanCode(VK_TAB);
    if (k == _XOR_("escape") || k == _XOR_("esc"))
        return VkToScanCode(VK_ESCAPE);
    if (k == _XOR_("shift"))      return VkToScanCode(VK_SHIFT);
    if (k == _XOR_("ctrl") || k == _XOR_("control"))
        return VkToScanCode(VK_CONTROL);
    if (k == _XOR_("alt"))        return VkToScanCode(VK_MENU);
    if (k == _XOR_("delete"))     return VkToScanCode(VK_DELETE);
    if (k == _XOR_("insert"))     return VkToScanCode(VK_INSERT);
    if (k == _XOR_("home"))       return VkToScanCode(VK_HOME);
    if (k == _XOR_("end"))        return VkToScanCode(VK_END);
    if (k == _XOR_("pageup"))     return VkToScanCode(VK_PRIOR);
    if (k == _XOR_("pagedown"))   return VkToScanCode(VK_NEXT);

    // ===== Function Keys F1–F12 =====
    if (k[0] == 'f' && k.length() <= 3)
    {
        int num = atoi(k.substr(1).c_str());
        if (num >= 1 && num <= 24)
            return VkToScanCode(VK_F1 + (num - 1));
    }

    return {}; // unknown key
}

InterceptionContext interception_create_context(void)
{
    InterceptionDeviceArray device_array = 0;
    char* device_name = _XOR_("\\\\.\\interception00");
    DWORD bytes_returned;
    InterceptionDevice i;

    device_array = (InterceptionDeviceArray)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, INTERCEPTION_MAX_DEVICE * sizeof(*((InterceptionDeviceArray)0)));
    if (!device_array) return 0;

    for (i = 0; i < INTERCEPTION_MAX_DEVICE; ++i)
    {
        HANDLE zero_padded_handle[2] = { 0 };

        sprintf(&device_name[sizeof(device_name) - 3], _XOR_("%02d"), i);

        device_array[i].handle = CreateFileA(device_name, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);

        if (device_array[i].handle == INVALID_HANDLE_VALUE) {
            interception_destroy_context(device_array);
            return 0;
        }

        device_array[i].unempty = CreateEventA(NULL, TRUE, FALSE, NULL);

        if (device_array[i].unempty == NULL)
        {
            interception_destroy_context(device_array);
            return 0;
        }

        zero_padded_handle[0] = device_array[i].unempty;

        if (!DeviceIoControl(device_array[i].handle, IOCTL_SET_EVENT, zero_padded_handle, sizeof(zero_padded_handle), NULL, 0, &bytes_returned, NULL))
        {
            interception_destroy_context(device_array);
            return 0;
        }
    }

    return device_array;
}

void interception_destroy_context(InterceptionContext context)
{
    InterceptionDeviceArray device_array = (InterceptionDeviceArray)context;
    unsigned int i;

    if (!context) return;

    for (i = 0; i < INTERCEPTION_MAX_DEVICE; ++i)
    {
        if (device_array[i].handle != INVALID_HANDLE_VALUE)
            CloseHandle(device_array[i].handle);

        if (device_array[i].unempty != NULL)
            CloseHandle(device_array[i].unempty);
    }

    HeapFree(GetProcessHeap(), 0, context);
}

InterceptionPrecedence interception_get_precedence(InterceptionContext context, InterceptionDevice device)
{
    InterceptionDeviceArray device_array = (InterceptionDeviceArray)context;
    InterceptionPrecedence precedence = 0;
    DWORD bytes_returned;

    if (context && device_array[device - 1].handle)
        DeviceIoControl(device_array[device - 1].handle, IOCTL_GET_PRECEDENCE, NULL, 0, (LPVOID)&precedence, sizeof(InterceptionPrecedence), &bytes_returned, NULL);

    return precedence;
}

void interception_set_precedence(InterceptionContext context, InterceptionDevice device, InterceptionPrecedence precedence)
{
    InterceptionDeviceArray device_array = (InterceptionDeviceArray)context;
    DWORD bytes_returned;

    if (context && device_array[device - 1].handle)
        DeviceIoControl(device_array[device - 1].handle, IOCTL_SET_PRECEDENCE, (LPVOID)&precedence, sizeof(InterceptionPrecedence), NULL, 0, &bytes_returned, NULL);
}

InterceptionFilter interception_get_filter(InterceptionContext context, InterceptionDevice device)
{
    InterceptionDeviceArray device_array = (InterceptionDeviceArray)context;
    InterceptionFilter filter = 0;
    DWORD bytes_returned;

    if (context && device_array[device - 1].handle)
        DeviceIoControl(device_array[device - 1].handle, IOCTL_GET_FILTER, NULL, 0, (LPVOID)&filter, sizeof(InterceptionFilter), &bytes_returned, NULL);

    return filter;
}

void interception_set_filter(InterceptionContext context, InterceptionPredicate interception_predicate, InterceptionFilter filter)
{
    InterceptionDeviceArray device_array = (InterceptionDeviceArray)context;
    InterceptionDevice i;
    DWORD bytes_returned;

    if (context)
        for (i = 0; i < INTERCEPTION_MAX_DEVICE; ++i)
            if (device_array[i].handle && interception_predicate(i + 1))
                DeviceIoControl(device_array[i].handle, IOCTL_SET_FILTER, (LPVOID)&filter, sizeof(InterceptionFilter), NULL, 0, &bytes_returned, NULL);
}

InterceptionDevice interception_wait(InterceptionContext context)
{
    return interception_wait_with_timeout(context, INFINITE);
}

InterceptionDevice interception_wait_with_timeout(InterceptionContext context, unsigned long milliseconds)
{
    InterceptionDeviceArray device_array = (InterceptionDeviceArray)context;
    HANDLE wait_handles[INTERCEPTION_MAX_DEVICE];
    DWORD i, j, k;

    if (!context) return 0;

    for (i = 0, j = 0; i < INTERCEPTION_MAX_DEVICE; ++i)
    {
        if (device_array[i].unempty)
            wait_handles[j++] = device_array[i].unempty;
    }

    k = WaitForMultipleObjects(j, wait_handles, FALSE, milliseconds);

    if (k == WAIT_FAILED || k == WAIT_TIMEOUT) return 0;

    for (i = 0, j = 0; i < INTERCEPTION_MAX_DEVICE; ++i)
    {
        if (device_array[i].unempty)
            if (k == j++)
                break;
    }

    return i + 1;
}

int interception_send(InterceptionContext context, InterceptionDevice device, const InterceptionStroke* stroke, unsigned int nstroke)
{
    InterceptionDeviceArray device_array = (InterceptionDeviceArray)context;
    DWORD strokeswritten = 0;

    if (context == 0 || nstroke == 0 || interception_is_invalid(device) || !device_array[device - 1].handle) return 0;

    if (interception_is_keyboard(device))
    {
        PKEYBOARD_INPUT_DATA rawstrokes = (PKEYBOARD_INPUT_DATA)HeapAlloc(GetProcessHeap(), 0, nstroke * sizeof(KEYBOARD_INPUT_DATA));
        unsigned int i;

        if (!rawstrokes) return 0;

        for (i = 0; i < nstroke; ++i)
        {
            InterceptionKeyStroke* key_stroke = (InterceptionKeyStroke*)stroke;

            rawstrokes[i].UnitId = 0;
            rawstrokes[i].MakeCode = key_stroke[i].code;
            rawstrokes[i].Flags = key_stroke[i].state;
            rawstrokes[i].Reserved = 0;
            rawstrokes[i].ExtraInformation = key_stroke[i].information;
        }

        DeviceIoControl(device_array[device - 1].handle, IOCTL_WRITE, rawstrokes, (DWORD)nstroke * sizeof(KEYBOARD_INPUT_DATA), NULL, 0, &strokeswritten, NULL);

        HeapFree(GetProcessHeap(), 0, rawstrokes);

        strokeswritten /= sizeof(KEYBOARD_INPUT_DATA);
    }
    else
    {
        PMOUSE_INPUT_DATA rawstrokes = (PMOUSE_INPUT_DATA)HeapAlloc(GetProcessHeap(), 0, nstroke * sizeof(MOUSE_INPUT_DATA));
        unsigned int i;

        if (!rawstrokes) return 0;

        for (i = 0; i < nstroke; ++i)
        {
            InterceptionMouseStroke* mouse_stroke = (InterceptionMouseStroke*)stroke;

            rawstrokes[i].UnitId = 0;
            rawstrokes[i].Flags = mouse_stroke[i].flags;
            rawstrokes[i].ButtonFlags = mouse_stroke[i].state;
            rawstrokes[i].ButtonData = mouse_stroke[i].rolling;
            rawstrokes[i].RawButtons = 0;
            rawstrokes[i].LastX = mouse_stroke[i].x;
            rawstrokes[i].LastY = mouse_stroke[i].y;
            rawstrokes[i].ExtraInformation = mouse_stroke[i].information;
        }

        DeviceIoControl(device_array[device - 1].handle, IOCTL_WRITE, rawstrokes, (DWORD)nstroke * sizeof(MOUSE_INPUT_DATA), NULL, 0, &strokeswritten, NULL);

        HeapFree(GetProcessHeap(), 0, rawstrokes);

        strokeswritten /= sizeof(MOUSE_INPUT_DATA);
    }

    return strokeswritten;
}

int interception_receive(InterceptionContext context, InterceptionDevice device, InterceptionStroke* stroke, unsigned int nstroke)
{
    InterceptionDeviceArray device_array = (InterceptionDeviceArray)context;
    DWORD strokesread = 0;

    if (context == 0 || nstroke == 0 || interception_is_invalid(device) || !device_array[device - 1].handle) return 0;

    if (interception_is_keyboard(device))
    {
        PKEYBOARD_INPUT_DATA rawstrokes = (PKEYBOARD_INPUT_DATA)HeapAlloc(GetProcessHeap(), 0, nstroke * sizeof(KEYBOARD_INPUT_DATA));
        unsigned int i;

        if (!rawstrokes) return 0;

        DeviceIoControl(device_array[device - 1].handle, IOCTL_READ, NULL, 0, rawstrokes, (DWORD)nstroke * sizeof(KEYBOARD_INPUT_DATA), &strokesread, NULL);

        strokesread /= sizeof(KEYBOARD_INPUT_DATA);

        for (i = 0; i < (unsigned int)strokesread; ++i)
        {
            InterceptionKeyStroke* key_stroke = (InterceptionKeyStroke*)stroke;

            key_stroke[i].code = rawstrokes[i].MakeCode;
            key_stroke[i].state = rawstrokes[i].Flags;
            key_stroke[i].information = rawstrokes[i].ExtraInformation;
        }

        HeapFree(GetProcessHeap(), 0, rawstrokes);
    }
    else
    {
        PMOUSE_INPUT_DATA rawstrokes = (PMOUSE_INPUT_DATA)HeapAlloc(GetProcessHeap(), 0, nstroke * sizeof(MOUSE_INPUT_DATA));
        unsigned int i;

        if (!rawstrokes) return 0;

        DeviceIoControl(device_array[device - 1].handle, IOCTL_READ, NULL, 0, rawstrokes, (DWORD)nstroke * sizeof(MOUSE_INPUT_DATA), &strokesread, NULL);

        strokesread /= sizeof(MOUSE_INPUT_DATA);

        for (i = 0; i < (unsigned int)strokesread; ++i)
        {
            InterceptionMouseStroke* mouse_stroke = (InterceptionMouseStroke*)stroke;

            mouse_stroke[i].flags = rawstrokes[i].Flags;
            mouse_stroke[i].state = rawstrokes[i].ButtonFlags;
            mouse_stroke[i].rolling = rawstrokes[i].ButtonData;
            mouse_stroke[i].x = rawstrokes[i].LastX;
            mouse_stroke[i].y = rawstrokes[i].LastY;
            mouse_stroke[i].information = rawstrokes[i].ExtraInformation;
        }

        HeapFree(GetProcessHeap(), 0, rawstrokes);
    }

    return strokesread;
}

unsigned int interception_get_hardware_id(InterceptionContext context, InterceptionDevice device, void* hardware_id_buffer, unsigned int buffer_size)
{
    InterceptionDeviceArray device_array = (InterceptionDeviceArray)context;
    DWORD output_size = 0;

    if (context == 0 || interception_is_invalid(device) || !device_array[device - 1].handle) return 0;

    DeviceIoControl(device_array[device - 1].handle, IOCTL_GET_HARDWARE_ID, NULL, 0, hardware_id_buffer, buffer_size, &output_size, NULL);

    return output_size;
}

int interception_is_invalid(InterceptionDevice device)
{
    return !interception_is_keyboard(device) && !interception_is_mouse(device);
}

int interception_is_keyboard(InterceptionDevice device)
{
    return device >= INTERCEPTION_KEYBOARD(0) && device <= INTERCEPTION_KEYBOARD(INTERCEPTION_MAX_KEYBOARD - 1);
}

int interception_is_mouse(InterceptionDevice device)
{
    return device >= INTERCEPTION_MOUSE(0) && device <= INTERCEPTION_MOUSE(INTERCEPTION_MAX_MOUSE - 1);
}
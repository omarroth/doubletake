//go:build windows && cgo

#include "tray_windows.h"
#include <shellapi.h>
#include <windowsx.h>

#define DT_TRAY_CALLBACK (WM_APP + 1)
#define DT_TRAY_UPDATE (WM_APP + 2)
#define DT_TRAY_TIMER 1
#define DT_TRAY_ICON 1

extern void dtTrayEvent(HWND window, int event, int x, int y);

static const WCHAR window_class[] = L"doubletake.tray";
static UINT taskbar_created;
static NOTIFYICONDATAW icon;

/* The widget owns one notification icon per Windows session. */
HANDLE dt_tray_lock(DWORD *error) {
    HANDLE lock = CreateMutexW(NULL, FALSE, L"Local\\doubletake.tray");
    *error = GetLastError();
    if (lock && *error == ERROR_ALREADY_EXISTS) {
        CloseHandle(lock);
        return NULL;
    }
    return lock;
}

static BOOL add_icon(HWND window) {
    icon.cbSize = sizeof(icon);
    icon.hWnd = window;
    icon.uID = DT_TRAY_ICON;
    icon.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
    icon.uCallbackMessage = DT_TRAY_CALLBACK;
    icon.hIcon = LoadIconW(NULL, MAKEINTRESOURCEW(32512)); /* IDI_APPLICATION */
    if (icon.szTip[0] == L'\0') {
        lstrcpynW(icon.szTip, L"doubletake", ARRAYSIZE(icon.szTip));
    }
    if (!Shell_NotifyIconW(NIM_ADD, &icon)) {
        return FALSE;
    }
    icon.uVersion = NOTIFYICON_VERSION_4;
    Shell_NotifyIconW(NIM_SETVERSION, &icon);
    return TRUE;
}

static LRESULT CALLBACK tray_window_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    if (taskbar_created != 0 && message == taskbar_created) {
        add_icon(window);
        return 0;
    }
    switch (message) {
    case WM_TIMER:
        if (wparam == DT_TRAY_TIMER) {
            dtTrayEvent(window, DT_TRAY_REFRESH, 0, 0);
        }
        return 0;
    case DT_TRAY_UPDATE:
        dtTrayEvent(window, DT_TRAY_UPDATED, 0, 0);
        return 0;
    case DT_TRAY_CALLBACK:
        switch (LOWORD(lparam)) {
        case NIN_SELECT:
        case NIN_KEYSELECT:
        case WM_CONTEXTMENU:
            dtTrayEvent(window, DT_TRAY_MENU, GET_X_LPARAM(wparam), GET_Y_LPARAM(wparam));
            break;
        case WM_LBUTTONUP:
        case WM_RBUTTONUP: {
            /* Also accept the legacy callbacks if setting version 4 failed. */
            if (HIWORD(lparam) == 0) {
                POINT point;
                if (GetCursorPos(&point)) {
                    dtTrayEvent(window, DT_TRAY_MENU, point.x, point.y);
                }
            }
            break;
        }
        }
        return 0;
    case WM_DESTROY:
        KillTimer(window, DT_TRAY_TIMER);
        Shell_NotifyIconW(NIM_DELETE, &icon);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

DWORD dt_tray_run(void) {
    HINSTANCE instance = GetModuleHandleW(NULL);
    WNDCLASSW cls = {0};
    cls.lpfnWndProc = tray_window_proc;
    cls.hInstance = instance;
    cls.lpszClassName = window_class;
    taskbar_created = RegisterWindowMessageW(L"TaskbarCreated");
    if (!RegisterClassW(&cls)) {
        return GetLastError();
    }
    /* An invisible top-level window receives Explorer restart broadcasts. */
    HWND window = CreateWindowExW(WS_EX_TOOLWINDOW, window_class, L"doubletake",
                                  WS_POPUP, 0, 0, 0, 0, NULL, NULL, instance, NULL);
    if (!window) {
        return GetLastError();
    }
    if (!add_icon(window)) {
        DestroyWindow(window);
        return ERROR_NOT_READY;
    }
    if (!SetTimer(window, DT_TRAY_TIMER, 1000, NULL)) {
        DWORD error = GetLastError();
        DestroyWindow(window);
        return error ? error : ERROR_NOT_READY;
    }
    dtTrayEvent(window, DT_TRAY_READY, 0, 0);

    MSG msg;
    BOOL result;
    while ((result = GetMessageW(&msg, NULL, 0, 0)) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    if (result < 0) {
        DWORD error = GetLastError();
        DestroyWindow(window);
        return error;
    }
    return ERROR_SUCCESS;
}

void dt_tray_close(HWND window) {
    PostMessageW(window, WM_CLOSE, 0, 0);
}

void dt_tray_updated(HWND window) {
    PostMessageW(window, DT_TRAY_UPDATE, 0, 0);
}

void dt_tray_tip(HWND window, const WCHAR *text) {
    NOTIFYICONDATAW tip = {0};
    tip.cbSize = sizeof(tip);
    tip.hWnd = window;
    tip.uID = DT_TRAY_ICON;
    tip.uFlags = NIF_TIP | NIF_SHOWTIP;
    lstrcpynW(icon.szTip, text, ARRAYSIZE(icon.szTip));
    lstrcpynW(tip.szTip, text, ARRAYSIZE(tip.szTip));
    Shell_NotifyIconW(NIM_MODIFY, &tip);
}

UINT dt_tray_show_menu(HWND window, HMENU menu, int x, int y) {
    if (x == -1 && y == -1) {
        POINT point;
        GetCursorPos(&point);
        x = point.x;
        y = point.y;
    }
    SetForegroundWindow(window);
    UINT command = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON,
                                  x, y, 0, window, NULL);
    /* Restore normal dismissal and taskbar focus after the popup closes. */
    PostMessageW(window, WM_NULL, 0, 0);
    Shell_NotifyIconW(NIM_SETFOCUS, &icon);
    return command;
}

enum { DT_EDIT = 100 };

typedef struct {
    const WCHAR *title;
    const WCHAR *prompt;
    WCHAR *value;
    int capacity;
    BOOL secret;
} InputDialog;

static HWND add_control(HWND dialog, const WCHAR *class_name, const WCHAR *label,
                        DWORD style, DWORD ex_style, int id,
                        int x, int y, int width, int height) {
    RECT rect = { x, y, x + width, y + height };
    MapDialogRect(dialog, &rect);
    HWND control = CreateWindowExW(ex_style, class_name, label, style | WS_CHILD | WS_VISIBLE,
                                  rect.left, rect.top, rect.right - rect.left, rect.bottom - rect.top,
                                  dialog, (HMENU)(INT_PTR)id, GetModuleHandleW(NULL), NULL);
    if (control) {
        SendMessageW(control, WM_SETFONT, (WPARAM)GetStockObject(DEFAULT_GUI_FONT), TRUE);
    }
    return control;
}

static INT_PTR CALLBACK input_dialog_proc(HWND dialog, UINT message, WPARAM wparam, LPARAM lparam) {
    if (message == WM_INITDIALOG) {
        InputDialog *input = (InputDialog *)lparam;
        SetWindowLongPtrW(dialog, DWLP_USER, lparam);
        SetWindowTextW(dialog, input->title);
        add_control(dialog, L"STATIC", input->prompt, SS_NOPREFIX, 0, 0, 8, 8, 204, 26);
        DWORD style = WS_TABSTOP | ES_AUTOHSCROLL;
        if (input->secret) {
            style |= ES_PASSWORD;
        }
        HWND edit = add_control(dialog, L"EDIT", L"", style, WS_EX_CLIENTEDGE,
                                DT_EDIT, 8, 36, 204, 14);
        add_control(dialog, L"BUTTON", L"OK", WS_TABSTOP | BS_DEFPUSHBUTTON, 0, IDOK, 104, 60, 50, 14);
        add_control(dialog, L"BUTTON", L"Cancel", WS_TABSTOP | BS_PUSHBUTTON, 0, IDCANCEL, 162, 60, 50, 14);
        if (!edit) {
            EndDialog(dialog, -1);
            return TRUE;
        }
        SendMessageW(edit, EM_SETLIMITTEXT, input->capacity - 1, 0);
        SendMessageW(dialog, DM_SETDEFID, IDOK, 0);
        SetFocus(edit);
        return FALSE;
    }

    if (message == WM_CLOSE || (message == WM_COMMAND && LOWORD(wparam) == IDCANCEL)) {
        EndDialog(dialog, IDCANCEL);
        return TRUE;
    }
    if (message == WM_COMMAND && LOWORD(wparam) == IDOK) {
        InputDialog *input = (InputDialog *)GetWindowLongPtrW(dialog, DWLP_USER);
        if (GetDlgItemTextW(dialog, DT_EDIT, input->value, input->capacity) != 0) {
            EndDialog(dialog, IDOK);
        }
        return TRUE;
    }
    return FALSE;
}

INT_PTR dt_tray_ask(HWND window, const WCHAR *title, const WCHAR *prompt,
                   BOOL secret, WCHAR *value, int capacity) {
    /* A control-free template. WM_INITDIALOG lays out the controls. */
    union {
        struct {
            DLGTEMPLATE header;
            WORD no_menu, default_class, empty_title;
        } data;
        DWORD align;
    } template = {0};
    template.data.header.style = WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME | DS_CENTER;
    template.data.header.cx = 220;
    template.data.header.cy = 82;
    InputDialog input = { title, prompt, value, capacity, secret };
    return DialogBoxIndirectParamW(GetModuleHandleW(NULL), &template.data.header,
                                   window, input_dialog_proc, (LPARAM)&input);
}

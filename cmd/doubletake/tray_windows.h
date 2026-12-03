#ifndef DOUBLETTAKE_TRAY_WINDOWS_H
#define DOUBLETTAKE_TRAY_WINDOWS_H

#include <windows.h>

enum {
    DT_TRAY_READY,
    DT_TRAY_REFRESH,
    DT_TRAY_UPDATED,
    DT_TRAY_MENU
};

HANDLE dt_tray_lock(DWORD *error);
DWORD dt_tray_run(void);
void dt_tray_close(HWND window);
void dt_tray_updated(HWND window);
void dt_tray_tip(HWND window, const WCHAR *text);
UINT dt_tray_show_menu(HWND window, HMENU menu, int x, int y);
INT_PTR dt_tray_ask(HWND window, const WCHAR *title, const WCHAR *prompt,
                   BOOL secret, WCHAR *value, int capacity);

#endif

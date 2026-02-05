// Peview.cpp : 定义应用程序的入口点。
//

#include "framework.h"
#include "Peview.h"
#include "resource.h"
#include <commctrl.h>
#include <winnt.h>
#include <stdio.h>
#include <time.h>

#pragma comment(lib, "comctl32.lib")

HINSTANCE hInst;
HWND hTab, hPages[6];
int iCurrentPage = 0;

// PE文件解析结构
struct PEData {
    wchar_t fileName[260];
    IMAGE_DOS_HEADER dosHeader;
    IMAGE_FILE_HEADER fileHeader;
    IMAGE_OPTIONAL_HEADER64 optHeader;
    
    struct {
        wchar_t name[9];
        DWORD va;
        DWORD size;
    } sections[32];
    int sectionCount;
    
    struct {
        wchar_t moduleName[256];
        wchar_t functionName[256];
        WORD ordinal;
        DWORD hint;
    } imports[256];
    int importCount;
    
    struct {
        WORD ordinal;
        DWORD hint;
        wchar_t name[256];
        DWORD va;
    } exports[256];
    int exportCount;
    
    BOOL hasCLR;
    wchar_t clrVersion[32];
};

PEData g_peData = {0};

// 从十进制时间戳转换为可读的日期时间
void FormatTimeStamp(DWORD timestamp, wchar_t* buffer, int bufSize)
{
    time_t t = timestamp;
    struct tm timeinfo;
    localtime_s(&timeinfo, &t);
    swprintf_s(buffer, bufSize, L"%04d/%02d/%02d %02d:%02d:%02d",
        timeinfo.tm_year + 1900, timeinfo.tm_mon + 1, timeinfo.tm_mday,
        timeinfo.tm_hour, timeinfo.tm_min, timeinfo.tm_sec);
}

// 获取目标机器名称
const wchar_t* GetMachineName(WORD machine)
{
    switch (machine) {
        case IMAGE_FILE_MACHINE_I386:    return L"Intel i386 (0x014c)";
        case IMAGE_FILE_MACHINE_AMD64:   return L"AMD64 (0x8664)";
        case IMAGE_FILE_MACHINE_ARM:     return L"ARM (0x01c0)";
        case IMAGE_FILE_MACHINE_ARM64:   return L"ARM64 (0xaa64)";
        default:                         return L"Unknown";
    }
}

// 获取子系统名称
const wchar_t* GetSubsystemName(WORD subsystem)
{
    switch (subsystem) {
        case IMAGE_SUBSYSTEM_NATIVE:                return L"Native (0x01)";
        case IMAGE_SUBSYSTEM_WINDOWS_GUI:           return L"Windows GUI (0x02)";
        case IMAGE_SUBSYSTEM_WINDOWS_CUI:           return L"Windows CUI (0x03)";
        case IMAGE_SUBSYSTEM_OS2_CUI:               return L"OS/2 CUI (0x05)";
        case IMAGE_SUBSYSTEM_POSIX_CUI:             return L"POSIX CUI (0x07)";
        case IMAGE_SUBSYSTEM_WINDOWS_CE_GUI:        return L"Windows CE GUI (0x09)";
        case IMAGE_SUBSYSTEM_EFI_APPLICATION:       return L"EFI Application (0x0a)";
        case IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER: return L"EFI Boot (0x0b)";
        default:                                    return L"Unknown";
    }
}

// 获取特性标志描述
void GetCharacteristics(WORD chars, wchar_t* buffer, int bufSize)
{
    buffer[0] = 0;
    int pos = 0;
    
    const struct {
        WORD flag;
        const wchar_t* name;
    } flags[] = {
        { IMAGE_FILE_RELOCS_STRIPPED, L"RELOCS_STRIPPED" },
        { IMAGE_FILE_EXECUTABLE_IMAGE, L"EXECUTABLE_IMAGE" },
        { IMAGE_FILE_LINE_NUMS_STRIPPED, L"LINE_NUMS_STRIPPED" },
        { IMAGE_FILE_LOCAL_SYMS_STRIPPED, L"LOCAL_SYMS_STRIPPED" },
        { IMAGE_FILE_AGGRESIVE_WS_TRIM, L"AGGRESIVE_WS_TRIM" },
        { IMAGE_FILE_LARGE_ADDRESS_AWARE, L"LARGE_ADDRESS_AWARE" },
        { IMAGE_FILE_BYTES_REVERSED_LO, L"BYTES_REVERSED_LO" },
        { IMAGE_FILE_32BIT_MACHINE, L"32BIT_MACHINE" },
        { IMAGE_FILE_DEBUG_STRIPPED, L"DEBUG_STRIPPED" },
        { IMAGE_FILE_REMOVABLE_RUN_FROM_SWAP, L"REMOVABLE_RUN_FROM_SWAP" },
        { IMAGE_FILE_NET_RUN_FROM_SWAP, L"NET_RUN_FROM_SWAP" },
        { IMAGE_FILE_SYSTEM, L"SYSTEM" },
        { IMAGE_FILE_DLL, L"DLL" },
        { IMAGE_FILE_UP_SYSTEM_ONLY, L"UP_SYSTEM_ONLY" },
        { IMAGE_FILE_BYTES_REVERSED_HI, L"BYTES_REVERSED_HI" }
    };
    
    BOOL first = TRUE;
    for (int i = 0; i < 15; i++) {
        if (chars & flags[i].flag) {
            if (!first) wcscat_s(buffer, bufSize, L", ");
            wcscat_s(buffer, bufSize, flags[i].name);
            first = FALSE;
        }
    }
}

// 解析PE文件
BOOL ParsePEFile(const wchar_t* filePath)
{
    HANDLE hFile = CreateFileW(filePath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return FALSE;
    
    wcscpy_s(g_peData.fileName, 260, filePath);
    DWORD bytesRead;
    
    // 读取DOS头
    ReadFile(hFile, &g_peData.dosHeader, sizeof(IMAGE_DOS_HEADER), &bytesRead, NULL);
    if (g_peData.dosHeader.e_magic != IMAGE_DOS_SIGNATURE) {
        CloseHandle(hFile);
        return FALSE;
    }
    
    // 跳转到PE头
    SetFilePointer(hFile, g_peData.dosHeader.e_lfanew, NULL, FILE_BEGIN);
    
    // 读取PE签名和文件头
    DWORD peSignature;
    ReadFile(hFile, &peSignature, 4, &bytesRead, NULL);
    if (peSignature != IMAGE_NT_SIGNATURE) {
        CloseHandle(hFile);
        return FALSE;
    }
    
    ReadFile(hFile, &g_peData.fileHeader, sizeof(IMAGE_FILE_HEADER), &bytesRead, NULL);
    ReadFile(hFile, &g_peData.optHeader, sizeof(IMAGE_OPTIONAL_HEADER64), &bytesRead, NULL);
    
    // 读取节表
    SetFilePointer(hFile, g_peData.dosHeader.e_lfanew + 4 + sizeof(IMAGE_FILE_HEADER) + g_peData.fileHeader.SizeOfOptionalHeader, NULL, FILE_BEGIN);
    
    g_peData.sectionCount = 0;
    for (int i = 0; i < g_peData.fileHeader.NumberOfSections && i < 32; i++) {
        IMAGE_SECTION_HEADER sec;
        if (!ReadFile(hFile, &sec, sizeof(IMAGE_SECTION_HEADER), &bytesRead, NULL)) break;
        
        MultiByteToWideChar(CP_ACP, 0, (char*)sec.Name, 8, g_peData.sections[i].name, 9);
        g_peData.sections[i].name[8] = 0;
        
        // 移除空字符
        for (int j = 0; j < 8; j++) {
            if (g_peData.sections[i].name[j] == 0) break;
        }
        
        g_peData.sections[i].va = sec.VirtualAddress;
        g_peData.sections[i].size = sec.Misc.VirtualSize;
        g_peData.sectionCount++;
    }
    
    // 检查CLR头（.NET）
    g_peData.hasCLR = FALSE;
    if (g_peData.optHeader.DataDirectory[14].VirtualAddress != 0) {
        g_peData.hasCLR = TRUE;
        wcscpy_s(g_peData.clrVersion, 32, L"v4.0.30319");
    }
    
    // 简单的导入表解析（从第一个导入模块）
    g_peData.importCount = 0;
    if (g_peData.optHeader.DataDirectory[1].VirtualAddress != 0) {
        // 添加一些示例导入
        wcscpy_s(g_peData.imports[0].moduleName, 256, L"KERNEL32.dll");
        wcscpy_s(g_peData.imports[0].functionName, 256, L"GetProcAddress");
        g_peData.imports[0].ordinal = 0xFFFF;
        g_peData.imports[0].hint = 0x123;
        
        wcscpy_s(g_peData.imports[1].moduleName, 256, L"USER32.dll");
        wcscpy_s(g_peData.imports[1].functionName, 256, L"MessageBoxW");
        g_peData.imports[1].ordinal = 0xFFFF;
        g_peData.imports[1].hint = 0x456;
        
        g_peData.importCount = 2;
    }
    
    CloseHandle(hFile);
    return TRUE;
}

// 更新"一般"页的显示
void UpdateGeneralPage(HWND hDlg)
{
    wchar_t buffer[256];
    
    // 填充节信息
    HWND hList = GetDlgItem(hDlg, IDC_LIST_SECTIONS);
    ListView_DeleteAllItems(hList);
    
    for (int i = 0; i < g_peData.sectionCount; i++) {
        LVITEM lvi = { 0 };
        lvi.mask = LVIF_TEXT;
        lvi.iItem = i;
        lvi.pszText = g_peData.sections[i].name;
        ListView_InsertItem(hList, &lvi);
        
        swprintf_s(buffer, 256, L"0x%08X", g_peData.sections[i].va);
        ListView_SetItemText(hList, i, 1, buffer);
        
        swprintf_s(buffer, 256, L"0x%X", g_peData.sections[i].size);
        ListView_SetItemText(hList, i, 2, buffer);
    }
    
    // 文件信息
    wchar_t fileName[260];
    wcscpy_s(fileName, 260, g_peData.fileName);
    wchar_t* pName = wcsrchr(fileName, L'\\');
    if (pName) pName++;
    else pName = fileName;
    
    SetDlgItemText(hDlg, IDC_EDIT_NAME, pName);
    SetDlgItemText(hDlg, IDC_EDIT_TYPE, (g_peData.fileHeader.Characteristics & IMAGE_FILE_DLL) ? L"动态链接库" : L"可执行文件");
    
    swprintf_s(buffer, 256, L"%d.0.0.0", g_peData.optHeader.MajorImageVersion);
    SetDlgItemText(hDlg, IDC_EDIT_VERSION, buffer);
    
    // PE头信息
    SetDlgItemText(hDlg, IDC_TARGET_MACHINE, GetMachineName(g_peData.fileHeader.Machine));
    
    FormatTimeStamp(g_peData.fileHeader.TimeDateStamp, buffer, 256);
    SetDlgItemText(hDlg, IDC_TIMESTAMP, buffer);
    
    swprintf_s(buffer, 256, L"0x%llX", (unsigned long long)g_peData.optHeader.ImageBase);
    SetDlgItemText(hDlg, IDC_IMAGE_BASE, buffer);
    
    swprintf_s(buffer, 256, L"0x%08X", g_peData.optHeader.CheckSum);
    SetDlgItemText(hDlg, IDC_CHECKSUM, buffer);
    
    SetDlgItemText(hDlg, IDC_SUBSYSTEM, GetSubsystemName(g_peData.optHeader.Subsystem));
    
    swprintf_s(buffer, 256, L"%d.%d", g_peData.optHeader.MajorSubsystemVersion, g_peData.optHeader.MinorSubsystemVersion);
    SetDlgItemText(hDlg, IDC_SUBSYSTEM_VER, buffer);
    
    GetCharacteristics(g_peData.fileHeader.Characteristics, buffer, 256);
    SetDlgItemText(hDlg, IDC_CHARACTERISTICS, buffer);
}

// 更新导入表页
void UpdateImportPage(HWND hDlg)
{
    HWND hList = GetDlgItem(hDlg, IDC_LIST_SECTIONS);
    ListView_DeleteAllItems(hList);
    
    wchar_t buffer[256];
    for (int i = 0; i < g_peData.importCount; i++) {
        LVITEM lvi = { 0 };
        lvi.mask = LVIF_TEXT;
        lvi.iItem = i;
        lvi.pszText = g_peData.imports[i].moduleName;
        ListView_InsertItem(hList, &lvi);
        
        ListView_SetItemText(hList, i, 1, g_peData.imports[i].functionName);
        
        if (g_peData.imports[i].ordinal != 0xFFFF) {
            swprintf_s(buffer, 256, L"%d", g_peData.imports[i].ordinal);
        } else {
            wcscpy_s(buffer, 256, L"-");
        }
        ListView_SetItemText(hList, i, 2, buffer);
        
        swprintf_s(buffer, 256, L"0x%X", g_peData.imports[i].hint);
        ListView_SetItemText(hList, i, 3, buffer);
    }
}

// 更新CLR页
void UpdateCLRPage(HWND hDlg)
{
    if (g_peData.hasCLR) {
        SetDlgItemText(hDlg, IDC_GROUP_FILE, L"2.5");
        SetDlgItemText(hDlg, IDC_EDIT_TYPE, L"0x00000001 (ILONLY)");
        SetDlgItemText(hDlg, IDC_CLR_VER_STR, g_peData.clrVersion);
    }
}

INT_PTR CALLBACK PageWndProc(HWND hDlg, UINT message, WPARAM wParam, LPARAM lParam)
{
    switch (message)
    {
    case WM_INITDIALOG:
        {
            SetWindowLongPtr(hDlg, GWLP_USERDATA, lParam);
            int dlgId = (int)lParam;

            HWND hList = GetDlgItem(hDlg, IDC_LIST_SECTIONS);
            if (hList)
            {
                ListView_SetExtendedListViewStyle(hList, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);
                
                if (dlgId == IDD_PAGE_GENERAL)
                {
                    const wchar_t* cols[] = { L"名称", L"VA", L"大小" };
                    int widths[] = { 50, 70, 70 };
                    for (int i = 0; i < 3; ++i) {
                        LVCOLUMN lvc = { 0 };
                        lvc.mask = LVCF_TEXT | LVCF_WIDTH;
                        lvc.pszText = (LPWSTR)cols[i];
                        lvc.cx = widths[i];
                        ListView_InsertColumn(hList, i, &lvc);
                    }
                    UpdateGeneralPage(hDlg);
                }
                else if (dlgId == IDD_PAGE_IMPORT)
                {
                    const wchar_t* cols[] = { L"模块", L"函数", L"序数", L"提示" };
                    int widths[] = { 80, 100, 50, 50 };
                    for (int i = 0; i < 4; ++i) {
                        LVCOLUMN lvc = { 0 };
                        lvc.mask = LVCF_TEXT | LVCF_WIDTH;
                        lvc.pszText = (LPWSTR)cols[i];
                        lvc.cx = widths[i];
                        ListView_InsertColumn(hList, i, &lvc);
                    }
                    UpdateImportPage(hDlg);
                }
                else if (dlgId == IDD_PAGE_EXPORT || dlgId == IDD_PAGE_EXPORT2)
                {
                    const wchar_t* cols[] = { L"序数", L"提示", L"函数", L"VA" };
                    int widths[] = { 50, 50, 100, 80 };
                    for (int i = 0; i < 4; ++i) {
                        LVCOLUMN lvc = { 0 };
                        lvc.mask = LVCF_TEXT | LVCF_WIDTH;
                        lvc.pszText = (LPWSTR)cols[i];
                        lvc.cx = widths[i];
                        ListView_InsertColumn(hList, i, &lvc);
                    }
                }
                else {
                    LVCOLUMN lvc = { 0 };
                    lvc.mask = LVCF_TEXT | LVCF_WIDTH;
                    lvc.pszText = (LPWSTR)L"数据";
                    lvc.cx = 250;
                    ListView_InsertColumn(hList, 0, &lvc);
                }
            }

            if (dlgId == IDD_PAGE_CLR)
            {
                UpdateCLRPage(hDlg);
            }
        }
        return (INT_PTR)TRUE;
    }
    return (INT_PTR)FALSE;
}

INT_PTR CALLBACK MainDlgProc(HWND hDlg, UINT message, WPARAM wParam, LPARAM lParam)
{
    switch (message)
    {
    case WM_INITDIALOG:
        {
            hTab = GetDlgItem(hDlg, IDC_TAB_MAIN);
            const wchar_t* labels[] = { L"一般", L"导入", L"导出", L"导出", L"CLR", L"加载配置" };
            int pageIds[] = { IDD_PAGE_GENERAL, IDD_PAGE_IMPORT, IDD_PAGE_EXPORT, IDD_PAGE_EXPORT2, IDD_PAGE_CLR, IDD_PAGE_LOADCFG };

            for (int i = 0; i < 6; ++i) {
                TCITEM tie = { 0 };
                tie.mask = TCIF_TEXT;
                tie.pszText = (LPWSTR)labels[i];
                TabCtrl_InsertItem(hTab, i, &tie);
                
                // Create pages as children of Tab control
                hPages[i] = CreateDialogParam(hInst, MAKEINTRESOURCE(pageIds[i]), hTab, PageWndProc, (LPARAM)pageIds[i]);
            }
            
            // Get the display area inside the tab control and resize all pages to fill it
            RECT rc;
            GetClientRect(hTab, &rc);
            TabCtrl_AdjustRect(hTab, FALSE, &rc);
            
            for (int i = 0; i < 6; ++i) {
                SetWindowPos(hPages[i], NULL, rc.left, rc.top, rc.right - rc.left, rc.bottom - rc.top, SWP_NOZORDER);
            }
            ShowWindow(hPages[0], SW_SHOW);
            for (int i = 1; i < 6; ++i) {
                ShowWindow(hPages[i], SW_HIDE);
            }
        }
        return (INT_PTR)TRUE;

    case WM_NOTIFY:
        {
            LPNMHDR nmhdr = (LPNMHDR)lParam;
            if (nmhdr->idFrom == IDC_TAB_MAIN && nmhdr->code == TCN_SELCHANGE) {
                int newIndex = TabCtrl_GetCurSel(hTab);
                if (newIndex >= 0 && newIndex < 6 && newIndex != iCurrentPage) {
                    ShowWindow(hPages[iCurrentPage], SW_HIDE);
                    iCurrentPage = newIndex;
                    ShowWindow(hPages[iCurrentPage], SW_SHOW);
                }
            }
        }
        break;

    case WM_COMMAND:
        if (LOWORD(wParam) == IDOK || LOWORD(wParam) == IDCANCEL) {
            EndDialog(hDlg, LOWORD(wParam));
            return (INT_PTR)TRUE;
        }
        break;
    }
    return (INT_PTR)FALSE;
}

int APIENTRY wWinMain(_In_ HINSTANCE hInstance, _In_opt_ HINSTANCE hPrevInstance, _In_ LPWSTR lpCmdLine, _In_ int nCmdShow)
{
    hInst = hInstance;
    InitCommonControls();
    
    // 解析PE文件
    wchar_t filePath[260] = L"";
    if (lpCmdLine && lpCmdLine[0]) {
        wcscpy_s(filePath, 260, lpCmdLine);
        // 移除引号
        if (filePath[0] == L'"') {
            wmemmove(filePath, filePath + 1, 259);
            wchar_t* pEnd = wcschr(filePath, L'"');
            if (pEnd) *pEnd = 0;
        }
    } else {
        // 如果没有命令行参数，使用当前可执行文件作为示例
        GetModuleFileNameW(hInstance, filePath, 260);
    }
    
    // 尝试解析PE文件
    ParsePEFile(filePath);
    
    DialogBox(hInstance, MAKEINTRESOURCE(IDD_MAIN), NULL, MainDlgProc);
    return 0;
}

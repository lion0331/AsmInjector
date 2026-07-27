// AsmInjector.cpp : Pure Win32 API + C++20 - Assembly Code Injector
//

#include "pch.h"
#include "def.h"
#include "AsmInjector.h"
#include "Basic.h"
#include <iomanip>
#include <sstream>

// ============================================================================
// Helper: Load string from resource table
// ============================================================================
auto LoadStringById(HINSTANCE hInstance, int stringId) -> std::wstring
{
	wchar_t buf[512];
	const int len = LoadStringW(hInstance, stringId, buf, static_cast<int>(std::size(buf)));
	if (len > 0)
		return std::wstring(buf, len);
	return std::wstring();
}

// ============================================================================
// Helper: Append text to a read-only log edit control
// ============================================================================
void PrintLog(HWND hLogEdit, const wchar_t* text)
{
	const int logLen = GetWindowTextLengthW(hLogEdit);
	SendMessageW(hLogEdit, EM_SETSEL, logLen, logLen);
	const std::wstring line = std::wstring(text) + WRAP_LINE;
	SendMessageW(hLogEdit, EM_REPLACESEL, TRUE, reinterpret_cast<LPARAM>(line.c_str()));
}

// ============================================================================
// Init list view columns
// ============================================================================
void InitListViewColumns(HWND hList, HINSTANCE hInstance)
{
	ListView_SetExtendedListViewStyle(hList, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);

	LVCOLUMNW col = { 0 };
	col.mask = LVCF_TEXT | LVCF_FMT | LVCF_WIDTH;

	const auto pidStr = LoadStringById(hInstance, IDS_STRING_PROCESS_ID);
	const auto addrStr = LoadStringById(hInstance, IDS_STRING_MEMORY_ADDR);
	const auto sizeStr = LoadStringById(hInstance, IDS_STRING_MEMORY_SIZE);

	col.fmt = LVCFMT_CENTER;
	col.cx = 40;
	col.pszText = const_cast<wchar_t*>(pidStr.c_str());
	ListView_InsertColumn(hList, 0, &col);

	col.cx = 100;
	col.pszText = const_cast<wchar_t*>(addrStr.c_str());
	ListView_InsertColumn(hList, 1, &col);

	col.cx = 70;
	col.pszText = const_cast<wchar_t*>(sizeStr.c_str());
	ListView_InsertColumn(hList, 2, &col);
}

// ============================================================================
// On Inject button clicked
// ============================================================================
void OnInjectClicked(HWND hDlg, MainDialogState* state)
{
	const HWND hAsmEdit = GetDlgItem(hDlg, IDC_EDIT_ASM);
	const int textLen = GetWindowTextLengthW(hAsmEdit);
	if (textLen == 0)
	{
		MessageBoxW(hDlg,
			LoadStringById(state->hInstance, IDS_STRING_EMPTY_WARRING).c_str(),
			L"AsmInjector", MB_OK | MB_ICONWARNING);
		return;
	}

	// Read all lines from the ASM editor
	const int lineCount = static_cast<int>(SendMessageW(hAsmEdit, EM_GETLINECOUNT, 0, 0));
	std::vector<std::wstring> asmCode;
	for (int i = 0; i < lineCount; i++)
	{
		const int charIndex = static_cast<int>(SendMessageW(hAsmEdit, EM_LINEINDEX, i, 0));
		const int lineLength = static_cast<int>(SendMessageW(hAsmEdit, EM_LINELENGTH, charIndex, 0));
		if (lineLength > 0)
		{
			std::vector<wchar_t> lineBuf(lineLength + 1);
			// EM_GETLINE expects the buffer size in the first word
			*reinterpret_cast<WORD*>(lineBuf.data()) = static_cast<WORD>(lineLength + 1);
			SendMessageW(hAsmEdit, EM_GETLINE, i, reinterpret_cast<LPARAM>(lineBuf.data()));
			lineBuf[lineLength] = L'\0';
			std::wstring line(lineBuf.data());
			// Trim trailing \r\n
			while (!line.empty() && (line.back() == L'\r' || line.back() == L'\n'))
				line.pop_back();
			if (!line.empty())
				asmCode.push_back(std::move(line));
		}
	}

	BOOL translated = FALSE;
	const uint32_t processId = GetDlgItemInt(hDlg, IDC_EDIT_PROCESS_ID, &translated, FALSE);
	if (!translated || processId == 0)
	{
		MessageBoxW(hDlg, L"Please select a valid process ID first.", L"AsmInjector", MB_OK | MB_ICONWARNING);
		return;
	}

	const auto result = Basic::InjectAsmToProcess(processId, asmCode);

	// Log generated hex (only on success)
	if (Basic::injectStatus::success == result.status)
	{
		std::wstring logStr = LoadStringById(state->hInstance, IDS_STRING_GENERATE_HEX) + COLON;
		std::wostringstream hexStream;
		hexStream << std::hex << std::uppercase << std::setfill(L'0');
		for (const auto byte : result.hexCode)
			hexStream << std::setw(2) << static_cast<unsigned>(byte) << L' ';
		logStr += hexStream.str();
		PrintLog(GetDlgItem(hDlg, IDC_EDIT_LOG), logStr.c_str());
	}

	// Log status
	{
		std::wstring logStr = LoadStringById(state->hInstance, IDS_STRING_STATUS) + COLON;
		logStr += Basic::injectStatusStringTable[result.status];
		PrintLog(GetDlgItem(hDlg, IDC_EDIT_LOG), logStr.c_str());
	}

	// Log detailed error on parse failure
	if (Basic::injectStatus::asm_parse_fail == result.status)
	{
		std::wstring logStr = L"  >> " + result.errorMsg;
		PrintLog(GetDlgItem(hDlg, IDC_EDIT_LOG), logStr.c_str());

		const auto errTitle = LoadStringById(state->hInstance, IDS_STRING_ASM_ERROR);
		MessageBoxW(hDlg, result.errorMsg.c_str(),
			errTitle.c_str(), MB_OK | MB_ICONERROR);
	}

	// Add to memory list on success
	if (Basic::injectStatus::success == result.status)
	{
		const HWND hList = GetDlgItem(hDlg, IDC_LIST_FREE_MEMORY);
		LVITEMW item = { 0 };
		item.mask = LVIF_TEXT;
		item.iItem = 0;
		const auto pidStr = std::to_wstring(result.processId);
		item.pszText = const_cast<wchar_t*>(pidStr.c_str());
		const int row = ListView_InsertItem(hList, &item);

		std::wostringstream woss;
		woss << L"0x" << std::hex << std::uppercase
			<< reinterpret_cast<uintptr_t>(result.remoteAddr);
		const auto addrStr = woss.str();
		ListView_SetItemText(hList, row, 1, const_cast<wchar_t*>(addrStr.c_str()));

		const auto sizeStr2 = std::to_wstring(result.hexCode.size());
		ListView_SetItemText(hList, row, 2, const_cast<wchar_t*>(sizeStr2.c_str()));
	}
}

// ============================================================================
// Suspend / Resume process
// ============================================================================
void OnSuspendResumeClicked(HWND hDlg, MainDialogState* state, bool suspend)
{
	std::wstring log;
	BOOL translated = FALSE;
	const uint32_t processId = GetDlgItemInt(hDlg, IDC_EDIT_PROCESS_ID, &translated, FALSE);
	if (!translated || processId == 0)
	{
		log = std::wstring(suspend ? L"SuspendProcess" : L"ResumeProcess") + COLON
			+ LoadStringById(state->hInstance, IDS_STRING_UNSUCCESS);
		PrintLog(GetDlgItem(hDlg, IDC_EDIT_LOG), log.c_str());
		return;
	}

	const HANDLE processHandle = OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, processId);

	if (processHandle == nullptr)
	{
		log = std::wstring(suspend ? L"SuspendProcess" : L"ResumeProcess") + COLON
			+ LoadStringById(state->hInstance, IDS_STRING_UNSUCCESS);
		PrintLog(GetDlgItem(hDlg, IDC_EDIT_LOG), log.c_str());
		return;
	}

	const bool ok = suspend ? Basic::SuspendProcess(processHandle) : Basic::ResumeProcess(processHandle);
	const auto statusStr = ok ? LoadStringById(state->hInstance, IDS_STRING_SUCCESS)
		: LoadStringById(state->hInstance, IDS_STRING_UNSUCCESS);
	const auto actionStr = LoadStringById(state->hInstance,
		suspend ? IDS_STRING_SUSPEND_PROCESS : IDS_STRING_RESUME_PROCESS);
	log = actionStr + COLON + statusStr;
	PrintLog(GetDlgItem(hDlg, IDC_EDIT_LOG), log.c_str());
	CloseHandle(processHandle);
}

// ============================================================================
// Right-click: free memory from list
// ============================================================================
void OnRclickListFreeMemory(HWND hDlg, MainDialogState* state)
{
	const HWND hList = GetDlgItem(hDlg, IDC_LIST_FREE_MEMORY);
	const int selected = ListView_GetNextItem(hList, -1, LVNI_SELECTED);
	if (selected == -1) return;

	wchar_t pidBuf[32] = { 0 };
	wchar_t addrBuf[64] = { 0 };

	ListView_GetItemText(hList, selected, 0, pidBuf, static_cast<int>(std::size(pidBuf)));
	ListView_GetItemText(hList, selected, 1, addrBuf, static_cast<int>(std::size(addrBuf)));

	const auto processId = static_cast<uint32_t>(std::wcstoul(pidBuf, nullptr, 10));
	const auto base = reinterpret_cast<void*>(static_cast<uintptr_t>(std::wcstoull(addrBuf, nullptr, 16)));

	const HANDLE processHandle = OpenProcess(PROCESS_VM_OPERATION, FALSE, processId);
	if (processHandle && VirtualFreeEx(processHandle, base, 0, MEM_RELEASE))
	{
		ListView_DeleteItem(hList, selected);
		std::wstring log = LoadStringById(state->hInstance, IDS_STRING_FREEING_MEMORY)
			+ SPACE + addrBuf + COLON
			+ LoadStringById(state->hInstance, IDS_STRING_SUCCESS);
		PrintLog(GetDlgItem(hDlg, IDC_EDIT_LOG), log.c_str());
	}
	else
	{
		std::wstring log = LoadStringById(state->hInstance, IDS_STRING_FREEING_MEMORY)
			+ SPACE + addrBuf + COLON
			+ LoadStringById(state->hInstance, IDS_STRING_UNSUCCESS);
		PrintLog(GetDlgItem(hDlg, IDC_EDIT_LOG), log.c_str());
	}
	if (processHandle) CloseHandle(processHandle);
}

// ============================================================================
// Show context menu for memory list
// ============================================================================
void ShowContextMenu(HWND hDlg, HINSTANCE hInstance)
{
	const HMENU hMenu = LoadMenuW(hInstance, MAKEINTRESOURCEW(IDR_MENU_FREE_MEM_LIST));
	if (!hMenu) return;

	const HMENU hSubMenu = GetSubMenu(hMenu, 0);
	POINT pt;
	GetCursorPos(&pt);
	TrackPopupMenu(hSubMenu, TPM_LEFTALIGN | TPM_LEFTBUTTON, pt.x, pt.y, 0, hDlg, nullptr);
	DestroyMenu(hMenu);
}

// ============================================================================
// About dialog procedure
// ============================================================================
INT_PTR CALLBACK AboutDialogProc(HWND hDlg, UINT msg, WPARAM wParam, LPARAM /*lParam*/)
{
	switch (msg)
	{
	case WM_INITDIALOG:
		return TRUE;
	case WM_COMMAND:
		if (LOWORD(wParam) == IDOK || LOWORD(wParam) == IDCANCEL)
		{
			EndDialog(hDlg, LOWORD(wParam));
			return TRUE;
		}
		break;
	}
	return FALSE;
}

// ============================================================================
// Main dialog procedure
// ============================================================================
INT_PTR CALLBACK MainDialogProc(HWND hDlg, UINT msg, WPARAM wParam, LPARAM lParam)
{
	auto* state = reinterpret_cast<MainDialogState*>(
		GetWindowLongPtrW(hDlg, GWLP_USERDATA));

	switch (msg)
	{
	case WM_INITDIALOG:
	{
		// Allocate and store state
		state = new MainDialogState();
		state->hDlg = hDlg;
		state->hInstance = reinterpret_cast<HINSTANCE>(
			GetWindowLongPtrW(hDlg, GWLP_HINSTANCE));
		SetWindowLongPtrW(hDlg, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));

		// Load icon
		state->hIcon = LoadIconW(state->hInstance, MAKEINTRESOURCEW(IDR_MAINFRAME));
		SendMessageW(hDlg, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(state->hIcon));
		SendMessageW(hDlg, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(state->hIcon));

		// Add "About..." to system menu
		HMENU hSysMenu = GetSystemMenu(hDlg, FALSE);
		if (hSysMenu)
		{
			const auto aboutStr = LoadStringById(state->hInstance, IDS_ABOUTBOX);
			AppendMenuW(hSysMenu, MF_SEPARATOR, 0, nullptr);
			AppendMenuW(hSysMenu, MF_STRING, IDM_ABOUTBOX, aboutStr.c_str());
		}

		// Init list view columns
		InitListViewColumns(GetDlgItem(hDlg, IDC_LIST_FREE_MEMORY), state->hInstance);

		// Attach ProcessHunter to the chick icon control
		state->processHunter->Attach(GetDlgItem(hDlg, IDC_STATIC_CHICK),
			hDlg, state->hInstance);

		// Set localized text on all controls
		SetWindowTextW(hDlg, LoadStringById(state->hInstance, IDS_STRING_TITLE).c_str());
		SetDlgItemTextW(hDlg, IDC_STATIC_TIPS,
			LoadStringById(state->hInstance, IDS_STRING_TIPS).c_str());
		SetDlgItemTextW(hDlg, IDC_BUTTON_INJECT,
			LoadStringById(state->hInstance, IDS_STRING_INJECT).c_str());
		SetDlgItemTextW(hDlg, IDC_BUTTON_SUSPEND_PROCESS,
			LoadStringById(state->hInstance, IDS_STRING_SUSPEND_PROCESS).c_str());
		SetDlgItemTextW(hDlg, IDC_BUTTON_RESUME_PROCESS,
			LoadStringById(state->hInstance, IDS_STRING_RESUME_PROCESS).c_str());
		SetDlgItemTextW(hDlg, IDC_CHECK_KERNEL_MODE,
			LoadStringById(state->hInstance, IDS_STRING_KERNEL_MODE).c_str());
		SetDlgItemTextW(hDlg, IDC_STATIC_LOG,
			LoadStringById(state->hInstance, IDS_STRING_LOG).c_str());
		SetDlgItemTextW(hDlg, IDC_STATIC_WAIT_FOR_FREEING,
			LoadStringById(state->hInstance, IDS_STRING_WAIT_FOR_FREE_MEM).c_str());
		SetDlgItemTextW(hDlg, IDC_STATIC_PROCESSID,
			LoadStringById(state->hInstance, IDS_STRING_PROCESS_ID).c_str());

		state->initialized = true;
		return TRUE;
	}

	case WM_COMMAND:
	{
		if (!state || !state->initialized) break;

		const WORD id = LOWORD(wParam);
		switch (id)
		{
		case IDC_BUTTON_INJECT:
			OnInjectClicked(hDlg, state);
			return TRUE;

		case IDC_BUTTON_SUSPEND_PROCESS:
			OnSuspendResumeClicked(hDlg, state, true);
			return TRUE;

		case IDC_BUTTON_RESUME_PROCESS:
			OnSuspendResumeClicked(hDlg, state, false);
			return TRUE;

		case ID_FREE:
			OnRclickListFreeMemory(hDlg, state);
			return TRUE;

		case IDOK:
		case IDCANCEL:
			DestroyWindow(hDlg);
			return TRUE;
		}
		break;
	}

	case WM_SYSCOMMAND:
		if ((wParam & 0xFFF0) == IDM_ABOUTBOX)
		{
			if (state)
				DialogBoxW(state->hInstance, MAKEINTRESOURCEW(IDD_ABOUTBOX),
					hDlg, AboutDialogProc);
			return TRUE;
		}
		break;

	case WM_NOTIFY:
	{
		if (!state) break;
		const auto* nmhdr = reinterpret_cast<NMHDR*>(lParam);
		if (nmhdr->idFrom == IDC_LIST_FREE_MEMORY && nmhdr->code == NM_RCLICK)
		{
			ShowContextMenu(hDlg, state->hInstance);
			return TRUE;
		}
		break;
	}

	case WM_PAINT:
	{
		if (IsIconic(hDlg) && state && state->hIcon)
		{
			PAINTSTRUCT ps;
			HDC hdc = BeginPaint(hDlg, &ps);
			SendMessageW(hDlg, WM_ICONERASEBKGND,
				reinterpret_cast<WPARAM>(hdc), 0);

			const int cxIcon = GetSystemMetrics(SM_CXICON);
			const int cyIcon = GetSystemMetrics(SM_CYICON);
			RECT rect;
			GetClientRect(hDlg, &rect);
			const int x = (rect.right - rect.left - cxIcon + 1) / 2;
			const int y = (rect.bottom - rect.top - cyIcon + 1) / 2;
			DrawIcon(hdc, x, y, state->hIcon);
			EndPaint(hDlg, &ps);
			return TRUE;
		}
		break;
	}

	case WM_QUERYDRAGICON:
		if (state && state->hIcon)
			return reinterpret_cast<INT_PTR>(state->hIcon);
		return 0;

	case WM_DESTROY:
		if (state)
		{
			state->processHunter->Detach();
			delete state;
			SetWindowLongPtrW(hDlg, GWLP_USERDATA, 0);
		}
		PostQuitMessage(0);
		return TRUE;
	}

	return FALSE;
}

// ============================================================================
// WinMain - Application entry point
// ============================================================================
int APIENTRY wWinMain(_In_ HINSTANCE hInstance,
	_In_opt_ HINSTANCE /*hPrevInstance*/,
	_In_ LPWSTR /*lpCmdLine*/,
	_In_ int /*nCmdShow*/)
{
	// Initialize common controls
	INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_WIN95_CLASSES };
	InitCommonControlsEx(&icc);

	// Set thread locale based on system language
	const auto systemLang = GetUserDefaultLCID();
	if (systemLang == zh_CN)
	{
		SetThreadLocale(MAKELCID(MAKELANGID(LANG_CHINESE, SUBLANG_CHINESE_SIMPLIFIED), SORT_DEFAULT));
	}
	else
	{
		SetThreadLocale(MAKELCID(MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), SORT_DEFAULT));
	}

	// Create the main dialog
	const HWND hDlg = CreateDialogParamW(hInstance,
		MAKEINTRESOURCEW(IDD_ASMINJECTOR_DIALOG),
		nullptr, MainDialogProc, 0);

	if (!hDlg)
	{
		MessageBoxW(nullptr, L"Failed to create main dialog.", L"Error",
			MB_OK | MB_ICONERROR);
		return 1;
	}

	ShowWindow(hDlg, SW_SHOW);
	UpdateWindow(hDlg);

	// Message loop
	MSG msg = { 0 };
	while (GetMessageW(&msg, nullptr, 0, 0))
	{
		if (!IsDialogMessageW(hDlg, &msg))
		{
			TranslateMessage(&msg);
			DispatchMessageW(&msg);
		}
	}

	return static_cast<int>(msg.wParam);
}

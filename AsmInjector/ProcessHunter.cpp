#include "pch.h"
#include "Basic.h"
#include "resource.h"
#include "ProcessHunter.h"

#define PROCESSHUNTER_SUBCLASS_ID 0x5048554E  // "PHUN"

// Win32 replacement for MFC's OleIconToCursor: converts an HICON to HCURSOR
static HCURSOR IconToCursor(HICON hIcon)
{
	if (!hIcon) return nullptr;

	ICONINFO ii = { 0 };
	if (!GetIconInfo(hIcon, &ii)) return nullptr;

	ii.fIcon = FALSE;  // create as cursor
	ii.xHotspot = 0;
	ii.yHotspot = 0;

	const HCURSOR hCursor = reinterpret_cast<HCURSOR>(CreateIconIndirect(&ii));

	if (ii.hbmColor) DeleteObject(ii.hbmColor);
	if (ii.hbmMask)  DeleteObject(ii.hbmMask);

	return hCursor;
}

ProcessHunter::~ProcessHunter()
{
	Detach();
}

void ProcessHunter::Attach(HWND hStatic, HWND hParent, HINSTANCE hInstance)
{
	m_hWnd = hStatic;
	m_hParent = hParent;

	m_hIcon = LoadIconW(hInstance, MAKEINTRESOURCEW(IDR_MAINFRAME));
	m_hCursor = IconToCursor(m_hIcon);

	SetWindowSubclass(hStatic, SubclassProc, PROCESSHUNTER_SUBCLASS_ID,
		reinterpret_cast<DWORD_PTR>(this));
}

void ProcessHunter::Detach()
{
	if (m_hWnd)
	{
		RemoveWindowSubclass(m_hWnd, SubclassProc, PROCESSHUNTER_SUBCLASS_ID);
		if (m_isDragging)
		{
			KillTimer(m_hWnd, m_timerId);
			ReleaseCapture();
		}
		m_hWnd = nullptr;
		m_hParent = nullptr;
	}
	if (m_hIcon)
	{
		DestroyIcon(m_hIcon);
		m_hIcon = nullptr;
	}
	if (m_hCursor)
	{
		DestroyCursor(m_hCursor);
		m_hCursor = nullptr;
	}
}

const wchar_t* ProcessHunter::GetTipsString(int stringId, HINSTANCE hInstance) const
{
	static wchar_t buf[256];
	if (LoadStringW(hInstance, stringId, buf, static_cast<int>(std::size(buf))) > 0)
		return buf;
	return L"";
}

LRESULT CALLBACK ProcessHunter::SubclassProc(HWND hWnd, UINT msg, WPARAM wParam,
	LPARAM lParam, UINT_PTR /*subclassId*/, DWORD_PTR refData)
{
	auto* self = reinterpret_cast<ProcessHunter*>(refData);

	switch (msg)
	{
	case WM_LBUTTONDOWN:
		self->OnLButtonDown();
		return 0;
	case WM_LBUTTONUP:
		self->OnLButtonUp();
		return 0;
	case WM_TIMER:
		self->OnTimer();
		return 0;
	case WM_DESTROY:
		self->Detach();
		break;
	}
	return DefSubclassProc(hWnd, msg, wParam, lParam);
}

void ProcessHunter::OnLButtonDown()
{
	m_isDragging = true;
	SetCapture(m_hWnd);
	SetCursor(m_hCursor);
	SendMessageW(m_hWnd, STM_SETICON, 0, 0);
	SetTimer(m_hWnd, m_timerId, 300, nullptr);
}

void ProcessHunter::OnLButtonUp()
{
	if (!m_isDragging) return;
	m_isDragging = false;
	ReleaseCapture();
	SendMessageW(m_hWnd, STM_SETICON, reinterpret_cast<WPARAM>(m_hIcon), 0);
	KillTimer(m_hWnd, m_timerId);
}

void ProcessHunter::OnTimer()
{
	const HWND desktopHwd = GetDesktopWindow();
	const HDC deskDC = GetWindowDC(desktopHwd);
	const int oldRop2 = SetROP2(deskDC, R2_NOTXORPEN);

	POINT cursorPos = { 0 };
	GetCursorPos(&cursorPos);

	const HWND hTargetWnd = Basic::SmallestWindowFromPoint(cursorPos);

	// Skip if target is our own process
	DWORD targetPid = 0;
	DWORD ourPid = 0;
	GetWindowThreadProcessId(hTargetWnd, &targetPid);
	GetWindowThreadProcessId(m_hWnd, &ourPid);

	if (targetPid == ourPid || hTargetWnd == nullptr)
	{
		SetROP2(deskDC, oldRop2);
		ReleaseDC(desktopHwd, deskDC);
		return;
	}

	GetWindowThreadProcessId(hTargetWnd, &targetPid);
	SetDlgItemInt(m_hParent, IDC_EDIT_PROCESS_ID, targetPid, FALSE);

	// Get window title
	const int titleLen = static_cast<int>(SendMessageW(hTargetWnd, WM_GETTEXTLENGTH, 0, 0));
	if (titleLen > 0)
	{
		const auto titleBuf = std::make_unique<wchar_t[]>(titleLen + 1);
		SendMessageW(hTargetWnd, WM_GETTEXT, titleLen + 1, reinterpret_cast<LPARAM>(titleBuf.get()));
		SetDlgItemTextW(m_hParent, IDC_STATIC_TIPS, titleBuf.get());
	}

	RECT rect = { 0 };
	GetWindowRect(hTargetWnd, &rect);

	if (rect.left < 0) rect.left = 0;
	if (rect.top < 0) rect.top = 0;

	const HPEN newPen = CreatePen(PS_SOLID, 3, RGB(125, 0, 125));
	const HGDIOBJ origPen = SelectObject(deskDC, newPen);
	Rectangle(deskDC, rect.left, rect.top, rect.right, rect.bottom);
	Sleep(200);
	Rectangle(deskDC, rect.left, rect.top, rect.right, rect.bottom);
	SetROP2(deskDC, oldRop2);
	SelectObject(deskDC, origPen);
	DeleteObject(newPen);
	ReleaseDC(desktopHwd, deskDC);
}

#pragma once

// ProcessHunter: A Win32 STATIC control subclass that allows the user
// to drag an icon to find and select target windows/processes.
class ProcessHunter
{
public:
	ProcessHunter() = default;
	~ProcessHunter();

	// Attach to a STATIC control. Must be called after dialog creation.
	void Attach(HWND hStatic, HWND hParent, HINSTANCE hInstance);
	void Detach();

	// Called when the parent dialog receives WM_COMMAND or notifications
	// that need to update the tips text; provides string loading.
	const wchar_t* GetTipsString(int stringId, HINSTANCE hInstance) const;

private:
	HWND m_hWnd = nullptr;
	HWND m_hParent = nullptr;
	HICON m_hIcon = nullptr;
	HCURSOR m_hCursor = nullptr;
	UINT_PTR m_timerId = 1;
	bool m_isDragging = false;

	static LRESULT CALLBACK SubclassProc(HWND hWnd, UINT msg, WPARAM wParam,
		LPARAM lParam, UINT_PTR subclassId, DWORD_PTR refData);

	void OnLButtonDown();
	void OnLButtonUp();
	void OnTimer();
};

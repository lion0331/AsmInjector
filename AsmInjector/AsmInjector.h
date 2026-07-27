#pragma once

#include "resource.h"
#include "ProcessHunter.h"
#include <memory>
#include <string>
#include <vector>

// Per-dialog state, allocated with new and stored via GWLP_USERDATA
struct MainDialogState
{
	HWND hDlg = nullptr;
	HINSTANCE hInstance = nullptr;
	HICON hIcon = nullptr;
	std::unique_ptr<ProcessHunter> processHunter;
	bool initialized = false;

	MainDialogState() : processHunter(std::make_unique<ProcessHunter>()) {}
	~MainDialogState()
	{
		if (hIcon) DestroyIcon(hIcon);
		// ProcessHunter::~ProcessHunter() calls Detach() automatically
	}
};

// Dialog procedure
INT_PTR CALLBACK MainDialogProc(HWND hDlg, UINT msg, WPARAM wParam, LPARAM lParam);

// Helper functions
auto LoadStringById(HINSTANCE hInstance, int stringId) -> std::wstring;
void PrintLog(HWND hLogEdit, const wchar_t* text);
void InitListViewColumns(HWND hList, HINSTANCE hInstance);
void OnInjectClicked(HWND hDlg, MainDialogState* state);
void OnSuspendResumeClicked(HWND hDlg, MainDialogState* state, bool suspend);
void OnRclickListFreeMemory(HWND hDlg, MainDialogState* state);
void ShowContextMenu(HWND hDlg, HINSTANCE hInstance);

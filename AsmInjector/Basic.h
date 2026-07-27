#pragma once
#include <iostream>
#include <tlhelp32.h>
#include <algorithm>
#include <sstream>
#include <vector>
#include <string>
#include <map>
#include "def.h"

namespace Basic
{
	// ------------------------------------------------------------------
	// Inject status & result
	// ------------------------------------------------------------------
	enum class injectStatus {
		success,
		open_process_no_access,
		asm_parse_fail
	};

	struct InjectResult {
		injectStatus status = injectStatus::success;
		uint32_t    processId = 0;
		void*       remoteAddr = nullptr;
		std::vector<unsigned char> hexCode;

		// Error details (only meaningful when status == asm_parse_fail)
		int         errorLine = -1;      // 1-indexed line number
		std::wstring errorMsg;           // Keystone error text
	};

	static std::map<injectStatus, std::wstring> injectStatusStringTable =
	{
		{injectStatus::success,              L"success"},
		{injectStatus::open_process_no_access, L"open_process_no_access"},
		{injectStatus::asm_parse_fail,       L"asm_parse_fail"}
	};

	// ------------------------------------------------------------------
	// Utility
	// ------------------------------------------------------------------
	auto wString2string(const std::wstring& wstr, unsigned int codepage = CP_ACP) -> std::string;
	auto string2wString(const std::string& str, unsigned int codepage = CP_ACP) -> std::wstring;

	// ------------------------------------------------------------------
	// Core functions
	// ------------------------------------------------------------------
	auto InjectAsmToProcess(uint32_t processId, const std::vector<std::wstring>& asmCode) -> InjectResult;
	auto SmallestWindowFromPoint(POINT point) -> HWND;
	auto SuspendProcess(HANDLE processHandle) -> bool;
	auto ResumeProcess(HANDLE processHandle) -> bool;
}

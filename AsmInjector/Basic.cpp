#include "pch.h"
#include "Basic.h"

#include "libs\\keystone\\include\\keystone.h"
#ifdef WIN32
#ifdef DEBUG
#pragma comment (lib,"libs/keystone/x64/keystoned.lib")
#else
#pragma comment (lib,"libs/keystone/x64/keystone.lib")
#endif
#else
#ifdef DEBUG
#pragma comment (lib,"libs/keystone/x86/keystoned.lib")
#else
#pragma comment (lib,"libs/keystone/x86/keystone.lib")
#endif
#endif

namespace Basic
{
	// ------------------------------------------------------------------
	// Dynamic loading of undocumented NT APIs from ntdll.dll
	// ------------------------------------------------------------------
	using NtSuspendProcess_t = LONG(NTAPI*)(HANDLE);
	using NtResumeProcess_t  = LONG(NTAPI*)(HANDLE);

	static NtSuspendProcess_t GetNtSuspendProcess()
	{
		static auto fn = reinterpret_cast<NtSuspendProcess_t>(
			GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSuspendProcess"));
		return fn;
	}
	static NtResumeProcess_t GetNtResumeProcess()
	{
		static auto fn = reinterpret_cast<NtResumeProcess_t>(
			GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtResumeProcess"));
		return fn;
	}

	// ------------------------------------------------------------------
	// String conversion
	// ------------------------------------------------------------------
	auto wString2string(const std::wstring& wstr, unsigned int codepage) -> std::string
	{
		const auto nwstrlen = ::WideCharToMultiByte(codepage, 0, wstr.c_str(), -1, nullptr, 0, nullptr, nullptr);
		if (nwstrlen > 0)
		{
			std::string str(nwstrlen, '\0');
			::WideCharToMultiByte(codepage, 0, wstr.c_str(), -1, (LPSTR)str.c_str(), nwstrlen, nullptr, nullptr);
			return str;
		}
		return {};
	}

	auto string2wString(const std::string& str, unsigned int codepage) -> std::wstring
	{
		const auto nstrlen = ::MultiByteToWideChar(codepage, 0, str.c_str(), -1, nullptr, 0);
		if (nstrlen > 0)
		{
			std::wstring wstr(nstrlen, L'\0');
			::MultiByteToWideChar(codepage, 0, str.c_str(), -1, (LPWSTR)wstr.c_str(), nstrlen);
			return wstr;
		}
		return {};
	}

	// ------------------------------------------------------------------
	// Suspend / Resume process
	// ------------------------------------------------------------------
	auto SuspendProcess(HANDLE processHandle) -> bool
	{
		const auto fn = GetNtSuspendProcess();
		return fn && fn(processHandle) >= 0;
	}

	auto ResumeProcess(HANDLE processHandle) -> bool
	{
		const auto fn = GetNtResumeProcess();
		return fn && fn(processHandle) >= 0;
	}

	// ------------------------------------------------------------------
	// Assembly → machine code (static: only used inside this TU)
	// ------------------------------------------------------------------
	static auto AsmToHex(bool isWow64, uint64_t addr, const std::vector<std::wstring>& asmCode,
		int* outErrorLine, std::wstring* outErrorMsg) -> std::vector<unsigned char>
	{
		std::vector<unsigned char> hexCode;
		if (asmCode.empty())
			return hexCode;

		const auto ksMode = isWow64 ? KS_MODE_32 : KS_MODE_64;
		ks_engine* ksEngine = nullptr;
		if (KS_ERR_OK != ks_open(KS_ARCH_X86, ksMode, &ksEngine))
		{
			if (outErrorMsg) *outErrorMsg = L"Failed to initialize Keystone assembler engine.";
			if (outErrorLine) *outErrorLine = 0;
			return hexCode;
		}

		int lineNum = 0;
		for (const auto& lineCode : asmCode)
		{
			++lineNum;
			unsigned char* ksOpCode = nullptr;
			size_t ksOpCodeSize = 0;
			size_t ksStatCount = 0;

			const auto lineCodeNarrow = wString2string(lineCode.c_str());
			if (-1 == ks_asm(ksEngine, lineCodeNarrow.c_str(), addr, &ksOpCode, &ksOpCodeSize, &ksStatCount))
			{
				hexCode.clear();
				if (outErrorLine) *outErrorLine = lineNum;
				if (outErrorMsg)
				{
					const auto ksErr = ks_errno(ksEngine);
					const char* errStr = ks_strerror(ksErr);
					*outErrorMsg = L"Line " + std::to_wstring(lineNum) + L": " + string2wString(errStr ? errStr : "unknown error");
				}
				break;
			}
			for (size_t i = 0; i < ksOpCodeSize; i++)
				hexCode.push_back(ksOpCode[i]);

			if (ksOpCode)
				ks_free(ksOpCode);
		}
		ks_close(ksEngine);
		return hexCode;
	}

	// ------------------------------------------------------------------
	// Inject ASM into remote process
	// ------------------------------------------------------------------
	auto InjectAsmToProcess(uint32_t processId, const std::vector<std::wstring>& asmCode) -> InjectResult
	{
		InjectResult result;
		result.status = injectStatus::success;

		BOOL isWow64 = FALSE;
		HANDLE processHandle = nullptr;
		void* remoteExecuteAddr = nullptr;

		processHandle = ::OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
			PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ, FALSE, processId);
		if (nullptr == processHandle)
		{
			result.status = injectStatus::open_process_no_access;
			return result;
		}

		if (FALSE == IsWow64Process(processHandle, &isWow64))
		{
			result.status = injectStatus::open_process_no_access;
			::CloseHandle(processHandle);
			return result;
		}

		// First pass: validate assembly and get size (addr=0)
		{
			int errLine = -1;
			std::wstring errMsg;
			auto asmHex = AsmToHex(isWow64, 0, asmCode, &errLine, &errMsg);
			if (asmHex.empty())
			{
				result.status = injectStatus::asm_parse_fail;
				result.errorLine = errLine;
				result.errorMsg = errMsg;
				::CloseHandle(processHandle);
				return result;
			}
		}

		// Allocate remote memory
		const size_t estimatedSize = 4096;
		remoteExecuteAddr = ::VirtualAllocEx(processHandle, nullptr, estimatedSize,
			MEM_COMMIT, PAGE_EXECUTE_READWRITE);
		if (nullptr == remoteExecuteAddr)
		{
			result.status = injectStatus::open_process_no_access;
			::CloseHandle(processHandle);
			return result;
		}

		// Second pass: assemble with real address
		{
			int errLine = -1;
			std::wstring errMsg;
			auto asmHex = AsmToHex(isWow64, reinterpret_cast<uint64_t>(remoteExecuteAddr),
				asmCode, &errLine, &errMsg);
			if (asmHex.empty())
			{
				result.status = injectStatus::asm_parse_fail;
				result.errorLine = errLine;
				result.errorMsg = errMsg;
				::VirtualFreeEx(processHandle, remoteExecuteAddr, 0, MEM_RELEASE);
				::CloseHandle(processHandle);
				return result;
			}
			asmHex.push_back(0xC3); // ret
			result.hexCode = std::move(asmHex);
		}

		if (FALSE == ::WriteProcessMemory(processHandle, remoteExecuteAddr,
			result.hexCode.data(), result.hexCode.size(), nullptr))
		{
			result.status = injectStatus::open_process_no_access;
			::VirtualFreeEx(processHandle, remoteExecuteAddr, 0, MEM_RELEASE);
			::CloseHandle(processHandle);
			return result;
		}

		const HANDLE threadHandle = ::CreateRemoteThread(processHandle, nullptr, 0,
			reinterpret_cast<LPTHREAD_START_ROUTINE>(remoteExecuteAddr), nullptr, 0, nullptr);
		if (nullptr == threadHandle)
		{
			result.status = injectStatus::open_process_no_access;
			::VirtualFreeEx(processHandle, remoteExecuteAddr, 0, MEM_RELEASE);
			::CloseHandle(processHandle);
			return result;
		}

		::CloseHandle(threadHandle);
		result.processId = processId;
		result.remoteAddr = remoteExecuteAddr;
		::CloseHandle(processHandle);
		return result;
	}

	// ------------------------------------------------------------------
	// Find smallest visible child window at point
	// ------------------------------------------------------------------
	auto SmallestWindowFromPoint(POINT point) -> HWND
	{
		RECT rect = { 0 }, tempRect = { 0 };
		HWND tempHwnd = nullptr;
		auto hwnd = ::WindowFromPoint(point);
		if (hwnd != nullptr) {
			::GetWindowRect(hwnd, &rect);
			const auto hParent = ::GetParent(hwnd);
			if (hParent != nullptr) {
				tempHwnd = hwnd;
				while ((tempHwnd = ::GetWindow(tempHwnd, GW_HWNDNEXT)) != nullptr) {
					::GetWindowRect(tempHwnd, &tempRect);
					if (::PtInRect(&tempRect, point) && ::GetParent(tempHwnd) == hParent && ::IsWindowVisible(tempHwnd)) {
						if (((tempRect.right - tempRect.left) * (tempRect.bottom - tempRect.top)) < ((rect.right - rect.left) * (rect.bottom - rect.top))) {
							hwnd = tempHwnd;
							rect = tempRect;
						}
					}
				}
			}
		}
		return hwnd;
	}
}

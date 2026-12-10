#include "VirtualMemory.h"

// Wine / Proton: the game replaces the first 5 bytes ("mov eax, <SSN>") of Wine's 32-bit
// ntdll!NtProtectVirtualMemory stub with a JMP to its own handler, which refuses our requests.
// The rest of Wine's stub ("mov edx, <dispatcher>; call edx; ret 14h") is left intact, so we load
// the syscall number ourselves and continue at stub + 5. The Windows direct-syscall path
// (NtProtectVirtualMemory.asm) can't be used on Wine (no WOW64 gate there).
static uint32_t wineSsnProtect = 0;
static uintptr_t wineProtectStubTail = 0;

static __declspec(naked) NTSTATUS NTAPI WineSyscall_NtProtectVirtualMemory(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG)
{
	__asm {
		mov eax, wineSsnProtect
		jmp dword ptr[wineProtectStubTail]
	}
}

NTSTATUS cVirtualMemory::NtProtectVirtualMemoryDirect(IN HANDLE process, IN OUT void** baseAddress, IN OUT size_t* size, IN uint32_t newProtection, OUT uint32_t* oldProtection) {
	typedef NTSTATUS(WINAPI* tNtPVM)(IN HANDLE ProcessHandle, IN OUT void** BaseAddress, IN OUT size_t* NumberOfBytesToProtect, IN uint32_t NewAccessProtection, OUT uint32_t* OldAccessProtection);

	static tNtPVM ntProtectVirtualMemory = nullptr;

	if (ntProtectVirtualMemory == nullptr) {
		const auto ntdll = GetModuleHandleW(L"ntdll.dll");
		if (ntdll == nullptr) return STATUS_DLL_NOT_FOUND;

		ntProtectVirtualMemory = reinterpret_cast<tNtPVM>(GetProcAddress(ntdll, "NtProtectVirtualMemory"));
		if (ntProtectVirtualMemory == nullptr) return STATUS_ENTRYPOINT_NOT_FOUND;
	}

	return ntProtectVirtualMemory(process, baseAddress, size, newProtection, oldProtection);
}

uint32_t cVirtualMemory::GetTextSectionAddress() {
	HMODULE hModule = GetModuleHandle(NULL);
	if (!hModule) {
		std::cerr << "Failed to get base address of the host process." << std::endl;
		return 0;
	}

	IMAGE_DOS_HEADER* dosHeader = (IMAGE_DOS_HEADER*)hModule;
	IMAGE_NT_HEADERS* ntHeaders = (IMAGE_NT_HEADERS*)((BYTE*)hModule + dosHeader->e_lfanew);

	IMAGE_SECTION_HEADER* sectionHeaders = (IMAGE_SECTION_HEADER*)((BYTE*)&ntHeaders->OptionalHeader +
		ntHeaders->FileHeader.SizeOfOptionalHeader);

	for (int i = 0; i < ntHeaders->FileHeader.NumberOfSections; ++i) {
		if (strncmp((char*)sectionHeaders[i].Name, ".text", 5) == 0) {

			DWORD textSectionVA = sectionHeaders[i].VirtualAddress;
			uint32_t textSectionAddress = (uint32_t)((BYTE*)hModule + textSectionVA);

			return textSectionAddress;
		}
	}

	std::cerr << "Failed to find the .text section." << std::endl;
	return 0;
}

uint32_t cVirtualMemory::GetTextSectionLength() {
	HMODULE hModule = GetModuleHandle(NULL);
	if (!hModule) {
		std::cerr << "Failed to get base address of the host process." << std::endl;
		return 0;
	}

	IMAGE_DOS_HEADER* dosHeader = (IMAGE_DOS_HEADER*)hModule;
	IMAGE_NT_HEADERS* ntHeaders = (IMAGE_NT_HEADERS*)((BYTE*)hModule + dosHeader->e_lfanew);

	IMAGE_SECTION_HEADER* sectionHeaders = (IMAGE_SECTION_HEADER*)((BYTE*)&ntHeaders->OptionalHeader +
		ntHeaders->FileHeader.SizeOfOptionalHeader);

	for (int i = 0; i < ntHeaders->FileHeader.NumberOfSections; ++i) {
		if (strncmp((char*)sectionHeaders[i].Name, ".text", 5) == 0) {
			uint32_t textSectionLength = sectionHeaders[i].Misc.VirtualSize;

			return textSectionLength;
		}
	}

	std::cerr << "Failed to find the .text section." << std::endl;
	return 0;
}

void cVirtualMemory::CheckMemoryProtection(void* address) {
	MEMORY_BASIC_INFORMATION mbi;
	if (VirtualQuery(address, &mbi, sizeof(mbi))) {
		std::cout << "Current Protection: ";

		switch (mbi.Protect) {
		case PAGE_EXECUTE_READ:
			std::cout << "PAGE_EXECUTE_READ" << std::endl;
			break;
		case PAGE_READONLY:
			std::cout << "PAGE_READONLY" << std::endl;
			break;
		case PAGE_READWRITE:
			std::cout << "PAGE_READWRITE" << std::endl;
			break;
		case PAGE_EXECUTE_READWRITE:
			std::cout << "PAGE_EXECUTE_READWRITE" << std::endl;
			break;
		default:
			std::cout << "Other protection flag: " << mbi.Protect << std::endl;
		}
	}
	else {
		std::cerr << "VirtualQuery failed. Error: " << GetLastError() << std::endl;
	}
}

bool cVirtualMemory::IsRunningOnWine() {
	static bool checked = false;
	static bool isWine = false;
	if (!checked) {
		HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
		if (hNtdll && GetProcAddress(hNtdll, "wine_get_version") != nullptr) {
			isWine = true;
		}
		checked = true;
	}
	return isWine;
}

NTSTATUS cVirtualMemory::RedirectedProtectVirtualMemory(LPVOID lpAddress, SIZE_T dwSize, DWORD flNewProtect, PDWORD lpflOldProtect)
{
	if (IsRunningOnWine()) {
		if (wineProtectStubTail != 0) {
			PVOID baseAddress = lpAddress;
			SIZE_T regionSize = dwSize;
			ULONG oldProtect = 0;
			NTSTATUS status = WineSyscall_NtProtectVirtualMemory(GetCurrentProcess(), &baseAddress, &regionSize, flNewProtect, &oldProtect);
			if (NT_SUCCESS(status) && lpflOldProtect) *lpflOldProtect = oldProtect;
			return status;
		}

		DWORD oldProtect = 0;
		if (VirtualProtect(lpAddress, dwSize, flNewProtect, &oldProtect)) {
			if (lpflOldProtect) *lpflOldProtect = oldProtect;
			return 0; // STATUS_SUCCESS
		}
		return 0xC0000001; // STATUS_UNSUCCESSFUL
	}

	const HANDLE ProcessHandle = GetCurrentProcess();

	if (IsLPVersion && pfnNtProtectVirtualMemory != nullptr)
	{
		std::cout << "Using the patched NtProtectVirtualMemory" << std::endl;
		SIZE_T NumberOfBytesToProtect = dwSize;
		return (pfnNtProtectVirtualMemory(ProcessHandle, &lpAddress, &NumberOfBytesToProtect, flNewProtect, lpflOldProtect));
	}

	std::cout << "Using the syscall for NtProtectVirtualMemory" << std::endl;
	return NtProtectVirtualMemory(ProcessHandle, &lpAddress, &dwSize, flNewProtect, lpflOldProtect);
}

static bool LoadNtDllFileContents(std::vector<char>& outBuffer)
{
	HMODULE ntDllModule = GetModuleHandleA("ntdll.dll");
	if (!ntDllModule)
	{
		std::cerr << "Failed to get ntdll.dll module" << std::endl;
		return false;
	}

	char ntDllPath[MAX_PATH + 1]{ 0 };
	if (GetModuleFileNameA(ntDllModule, ntDllPath, sizeof(ntDllPath)) == 0)
	{
		std::cerr << "Failed to get ntdll.dll path" << std::endl;
		return false;
	}

	FILE* file = nullptr;
	fopen_s(&file, ntDllPath, "rb");
	if (file == nullptr)
	{
		std::cerr << "Failed to open ntdll.dll for read" << std::endl;
		return false;
	}

	bool result = false;

	if (fseek(file, 0, SEEK_END) != 0)
	{
		std::cerr << "Failed to get ntdll.dll file size" << std::endl;
	}
	else
	{
		long fileSize = ftell(file);
		if (fileSize > 0)
		{
			outBuffer.resize(fileSize);

			fseek(file, 0, SEEK_SET);

			if (fread(outBuffer.data(), fileSize, 1, file) != 1)
			{
				std::cerr << "Failed to get ntdll.dll file size" << std::endl;
			}
			else
			{
				result = true;
			}
		}
	}

	fclose(file);
	file = nullptr;

	return result;
}

std::vector<unsigned char> GetUntouchedVirtualProtectBytes(unsigned numBytes)
{
	constexpr const char* fnName = "NtProtectVirtualMemory";
	std::wstring tmpFilePath = GetGamePath() + L"CDLC.ntdll.tmp";
	HMODULE untouchedMod = LoadLibraryW(tmpFilePath.c_str());
	HANDLE tmpFile = nullptr;
	std::vector<char> ntDllFileContents;

	if (!untouchedMod)
	{
		std::cout << "Loading ntdll.dll to memory" << std::endl;
		if (!LoadNtDllFileContents(ntDllFileContents))
		{
			return {};
		}
		else
		{
			std::cout << "Loaded ntdll.dll to memory: " << (ntDllFileContents.size() / 1024) << " kB" << std::endl;
		}

		tmpFile = CreateFileW(tmpFilePath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY | FILE_ATTRIBUTE_HIDDEN, nullptr);
		if (tmpFile == nullptr)
		{
			std::cerr << "Failed to open temporary file for writing" << std::endl;
			return {};
		}
		else
		{
			DWORD numBytesWritten = 0;

			const BOOL writeResult = WriteFile(tmpFile, ntDllFileContents.data(), ntDllFileContents.size(), &numBytesWritten, nullptr);
			if (!writeResult || numBytesWritten < ntDllFileContents.size())
			{
				std::cerr << "Error when writing to temporary file. Wrote " << numBytesWritten << " out of " << ntDllFileContents.size() << " bytes" << std::endl;
			}

			CloseHandle(tmpFile);
			tmpFile = nullptr;
		}

		untouchedMod = LoadLibraryW(tmpFilePath.c_str());
	}

	std::vector<unsigned char> result;
	if (untouchedMod)
	{
		void* proc = GetProcAddress(untouchedMod, fnName);

		if (!proc)
		{
			std::cout << "Failed to get " << fnName << " proc" << std::endl;
		}
		else
		{
			result.resize(numBytes);
			memcpy(result.data(), proc, numBytes);
		}

		FreeLibrary(untouchedMod);
	}

	DeleteFileW(tmpFilePath.c_str());
	return result;
}


static void* GenerateFixedProtectVirtualMemoryFn(void* originalFnPtr)
{
	constexpr unsigned numBytes = 10;
	std::cout << "Generating function to patch memory" << std::endl;
	std::vector<unsigned char> origBytes = GetUntouchedVirtualProtectBytes(5);

	if (origBytes.size() == 0)
	{
		std::cerr << "Failed get original data for patch memory function" << std::endl;
		return nullptr;
	}

	if (origBytes[0] != 0xb8)
	{
		char tmp[8];
		snprintf(tmp, 4, "%02x", origBytes[0]);
		std::cerr << "Unexpected instruction in original data of patch memory function: " << tmp << std::endl;
		return nullptr;
	}

	const long absDstJumpToOriginal = ((long)(BYTE*)originalFnPtr) + 5; // We want to jump to the instruction following the first "mov"
	BYTE* fnBytes = (BYTE*)VirtualAlloc(NULL, numBytes, MEM_COMMIT, PAGE_READWRITE);
	if (!fnBytes)
	{
		std::cerr << "Failed to allocate memory for new function" << std::endl;
		return nullptr;
	}

	BYTE* cursorBytes = fnBytes;
	memcpy(cursorBytes, origBytes.data(), 5);
	cursorBytes += 5;
	const long offset = (long)cursorBytes;
	*cursorBytes = 0xe9;
	++cursorBytes;
	const long targetRelAddress = absDstJumpToOriginal - ((long)offset + 5);
	*((long*)cursorBytes) = targetRelAddress;
	DWORD oldProtect = 0;

	if (!VirtualProtect(fnBytes, numBytes, PAGE_EXECUTE, &oldProtect))
	{
		VirtualFree(fnBytes, 0, MEM_RELEASE);
		fnBytes = nullptr;
	}
	return fnBytes;
}

/// <summary>
/// A raw (file-layout) 32-bit PE image with its headers already checked.
/// </summary>
struct RawPeImage
{
	const BYTE* buf = nullptr;
	size_t size = 0;
	const IMAGE_NT_HEADERS32* nt = nullptr;
	const IMAGE_SECTION_HEADER* sections = nullptr;

	// Offset 0 doubles as "not found" (see RvaToRaw), it's never a valid offset for the data we read
	bool InBounds(size_t offset, size_t len) const
	{
		return offset != 0 && offset <= size && len <= size - offset;
	}

	/// <returns>The file offset of the RVA, or 0 if no section contains it.</returns>
	size_t RvaToRaw(DWORD rva) const
	{
		for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
			const IMAGE_SECTION_HEADER& sec = sections[i];
			if (rva >= sec.VirtualAddress && rva < sec.VirtualAddress + sec.Misc.VirtualSize)
				return (size_t)rva - sec.VirtualAddress + sec.PointerToRawData;
		}
		return 0;
	}
};

/// <summary>
/// Checks the DOS, NT and section headers of a raw 32-bit PE image.
/// </summary>
/// <returns>False if the file isn't a valid 32-bit PE image.</returns>
static bool ParsePeHeaders(const std::vector<char>& file, RawPeImage& pe)
{
	pe.buf = (const BYTE*)file.data();
	pe.size = file.size();

	if (pe.size < sizeof(IMAGE_DOS_HEADER)) return false;
	auto dos = (const IMAGE_DOS_HEADER*)pe.buf;
	if (dos->e_magic != IMAGE_DOS_SIGNATURE || !pe.InBounds(dos->e_lfanew, sizeof(IMAGE_NT_HEADERS32))) return false;

	pe.nt = (const IMAGE_NT_HEADERS32*)(pe.buf + dos->e_lfanew);
	if (pe.nt->Signature != IMAGE_NT_SIGNATURE || pe.nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) return false;

	pe.sections = IMAGE_FIRST_SECTION(pe.nt);
	return pe.InBounds((const BYTE*)pe.sections - pe.buf, pe.nt->FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER));
}

/// <returns>The export directory, or nullptr if the image has none.</returns>
static const IMAGE_EXPORT_DIRECTORY* GetExportDirectory(const RawPeImage& pe)
{
	const DWORD exportRva = pe.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
	if (!exportRva) return nullptr;

	const size_t expOffset = pe.RvaToRaw(exportRva);
	if (!pe.InBounds(expOffset, sizeof(IMAGE_EXPORT_DIRECTORY))) return nullptr;
	return (const IMAGE_EXPORT_DIRECTORY*)(pe.buf + expOffset);
}

/// <summary>
/// Looks up an export by name.
/// </summary>
/// <returns>The file offset of the export's code, or 0 if it can't be found.</returns>
static size_t FindExportOffset(const RawPeImage& pe, const IMAGE_EXPORT_DIRECTORY* exp, const char* funcName)
{
	const size_t namesOffset = pe.RvaToRaw(exp->AddressOfNames);
	const size_t ordsOffset = pe.RvaToRaw(exp->AddressOfNameOrdinals);
	const size_t funcsOffset = pe.RvaToRaw(exp->AddressOfFunctions);
	if (!pe.InBounds(namesOffset, exp->NumberOfNames * sizeof(DWORD)) ||
		!pe.InBounds(ordsOffset, exp->NumberOfNames * sizeof(WORD)) ||
		!pe.InBounds(funcsOffset, exp->NumberOfFunctions * sizeof(DWORD))) return 0;

	auto names = (const DWORD*)(pe.buf + namesOffset);
	auto ords = (const WORD*)(pe.buf + ordsOffset);
	auto funcs = (const DWORD*)(pe.buf + funcsOffset);
	const size_t funcNameLen = strlen(funcName) + 1;

	for (DWORD i = 0; i < exp->NumberOfNames; i++) {
		const size_t nameOffset = pe.RvaToRaw(names[i]);
		if (!pe.InBounds(nameOffset, funcNameLen) || memcmp(pe.buf + nameOffset, funcName, funcNameLen) != 0)
			continue;

		if (ords[i] >= exp->NumberOfFunctions) return 0;
		return pe.RvaToRaw(funcs[ords[i]]);
	}

	return 0;
}

/// <summary>
/// Reads the syscall number ("mov eax, <SSN>") of an export from a raw (file-layout) PE image.
/// </summary>
/// <returns>0 if it can't be found.</returns>
static uint32_t ExtractSyscallNumberFromPE(const std::vector<char>& file, const char* funcName)
{
	RawPeImage pe;
	if (!ParsePeHeaders(file, pe)) return 0;

	const IMAGE_EXPORT_DIRECTORY* exp = GetExportDirectory(pe);
	if (!exp) return 0;

	const size_t codeOffset = FindExportOffset(pe, exp, funcName);
	if (!pe.InBounds(codeOffset, 5) || pe.buf[codeOffset] != 0xB8) return 0; // mov eax, <SSN>
	return *(const uint32_t*)(pe.buf + codeOffset + 1);
}

/// <summary>
/// Find Wine's NtProtectVirtualMemory stub tail and the syscall number to use with it.
/// </summary>
/// <returns>False if the stub doesn't look like Wine's i386 layout (then we fall back to VirtualProtect).</returns>
static bool InitWineProtectStub()
{
	HMODULE ntdllMod = GetModuleHandleA("ntdll.dll");
	if (!ntdllMod) return false;

	BYTE* pFunc = (BYTE*)GetProcAddress(ntdllMod, "NtProtectVirtualMemory");
	if (!pFunc) return false;

	// Wine i386 syscall stub: B8 <ssn> | BA <dispatcher> | FF D2 | C2 14 00
	if (pFunc[5] != 0xBA || pFunc[10] != 0xFF || pFunc[11] != 0xD2) {
		std::cerr << "NtProtectVirtualMemory doesn't match Wine's i386 stub layout" << std::endl;
		return false;
	}

	uint32_t ssn = 0;
	if (pFunc[0] == 0xB8) {
		// Not hooked (yet), take the syscall number straight from the stub
		ssn = *(uint32_t*)(pFunc + 1);
	}
	else {
		// Already hooked, take it from ntdll on disk
		std::vector<char> ntDllFileContents;
		if (LoadNtDllFileContents(ntDllFileContents))
			ssn = ExtractSyscallNumberFromPE(ntDllFileContents, "NtProtectVirtualMemory");
	}

	if (ssn == 0) {
		std::cerr << "Failed to find the syscall number of NtProtectVirtualMemory" << std::endl;
		return false;
	}

	wineSsnProtect = ssn;
	wineProtectStubTail = (uintptr_t)(pFunc + 5);
	return true;
}

void cVirtualMemory::InitMemoryManagement()
{
	if (IsRunningOnWine()) {
		if (InitWineProtectStub())
			std::cout << "Running under Wine/Proton: Calling NtProtectVirtualMemory through Wine's syscall stub" << std::endl;
		else
			std::cout << "Running under Wine/Proton: Falling back to VirtualProtect" << std::endl;
		return;
	}

	HMODULE ntdllMod = GetModuleHandleA("ntdll.dll");
	if (!ntdllMod)
	{
		std::cerr << "Failed get handle for ntdll.dll" << std::endl;
		return;
	}

	pfnNtProtectVirtualMemory = (Type_NtProtectVirtualMemory)GetProcAddress(ntdllMod, "NtProtectVirtualMemory");
	if (!pfnNtProtectVirtualMemory)
	{
		std::cerr << "Failed get original proc address for NtProtectVirtualMemory in ntdll.dll" << std::endl;
		pfnNtProtectVirtualMemory = nullptr;
		return;
	}

	void* fnFixedProtectVirtualMemory = GenerateFixedProtectVirtualMemoryFn(pfnNtProtectVirtualMemory);
	if (fnFixedProtectVirtualMemory)
	{
		pfnNtProtectVirtualMemory = (Type_NtProtectVirtualMemory)fnFixedProtectVirtualMemory;
	}
}


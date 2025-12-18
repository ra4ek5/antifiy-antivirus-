#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <iphlpapi.h>
#include <fwpmu.h>
#include <shlwapi.h>
#include <sstream>
#include <ShlObj.h>
#include <iomanip>
#include <thread>
#include <chrono>
#include <algorithm>
#include <map>
    #include <set>

using namespace std;

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "fwpuclnt.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "shlwapi.lib")

// ==================== CONFIGURATION ====================
struct Config {
    bool enableRealTimeMonitoring = true;
    bool enableFirewall = true;
    bool enableCloudScan = true;
    bool autoQuarantine = false;
    vector<string> scanExclusions = { "C:\\Windows\\System32", "C:\\Program Files" };
    int scanThreads = 2;
} config;

// ==================== INTER-PROCESS COMMUNICATION ====================
class ThreatNotification {
private:
    static const string PIPE_NAME;
    HANDLE hPipe;

public:
    ThreatNotification() : hPipe(INVALID_HANDLE_VALUE) {}

    bool ConnectToMonitor() {
        hPipe = CreateFileA(
            PIPE_NAME.c_str(),
            GENERIC_WRITE,
            0,
            NULL,
            OPEN_EXISTING,
            0,
            NULL
        );
        return (hPipe != INVALID_HANDLE_VALUE);
    }

    bool SendThreat(const string& malwareName, const string& filePath) {
        if (hPipe == INVALID_HANDLE_VALUE) return false;

        string message = malwareName + "|" + filePath;
        DWORD bytesWritten;
        return WriteFile(hPipe, message.c_str(), static_cast<DWORD>(message.length() + 1), &bytesWritten, NULL);
    }

    void Close() {
        if (hPipe != INVALID_HANDLE_VALUE) {
            CloseHandle(hPipe);
            hPipe = INVALID_HANDLE_VALUE;
        }
    }

    // Public method to get pipe name
    static const string& GetPipeName() {
        return PIPE_NAME;
    }
};

// Определение статической константы ВНЕ класса
const string ThreatNotification::PIPE_NAME = "\\\\.\\pipe\\AntivirusThreatPipe";

class ThreatReceiver {
private:
    HANDLE hPipe;

public:
    ThreatReceiver() : hPipe(INVALID_HANDLE_VALUE) {}

    bool CreatePipe() {
        hPipe = CreateNamedPipeA(
            ThreatNotification::GetPipeName().c_str(),  // Используем публичный метод для доступа
            PIPE_ACCESS_INBOUND,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            4096,
            4096,
            0,
            NULL
        );
        return (hPipe != INVALID_HANDLE_VALUE);
    }

    bool WaitForThreat(string& malwareName, string& filePath) {
        if (hPipe == INVALID_HANDLE_VALUE) return false;

        if (!ConnectNamedPipe(hPipe, NULL)) {
            if (GetLastError() != ERROR_PIPE_CONNECTED) {
                return false;
            }
        }

        char buffer[4096];
        DWORD bytesRead;
        if (ReadFile(hPipe, buffer, sizeof(buffer) - 1, &bytesRead, NULL)) {
            buffer[bytesRead] = '\0';
            string message(buffer);
            size_t pos = message.find('|');
            if (pos != string::npos) {
                malwareName = message.substr(0, pos);
                filePath = message.substr(pos + 1);
                return true;
            }
        }

        DisconnectNamedPipe(hPipe);
        return false;
    }

    void Close() {
        if (hPipe != INVALID_HANDLE_VALUE) {
            DisconnectNamedPipe(hPipe);
            CloseHandle(hPipe);
            hPipe = INVALID_HANDLE_VALUE;
        }
    }
};

// ==================== FILE SYSTEM HELPER CLASS ====================
class FileSystemHelper {
public:
    static bool FileExists(const string& path) {
        DWORD attrs = GetFileAttributesA(path.c_str());
        return (attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY));
    }

    static bool DirectoryExists(const string& path) {
        DWORD attrs = GetFileAttributesA(path.c_str());
        return (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY));
    }

    static bool CreateDirectoryRecursive(const string& path) {
        if (DirectoryExists(path)) return true;

        size_t pos = path.find_last_of("\\/");
        if (pos != string::npos) {
            string parent = path.substr(0, pos);
            if (!CreateDirectoryRecursive(parent)) return false;
        }

        return CreateDirectoryA(path.c_str(), NULL) != 0;
    }

    static string GetFileName(const string& path) {
        size_t pos = path.find_last_of("\\/");
        if (pos != string::npos) {
            return path.substr(pos + 1);
        }
        return path;
    }

    static void ScanDirectory(const string& path, vector<string>& files) {
        string searchPath = path + "\\*";
        WIN32_FIND_DATAA findData;
        HANDLE hFind = FindFirstFileA(searchPath.c_str(), &findData);

        if (hFind == INVALID_HANDLE_VALUE) return;

        do {
            if (strcmp(findData.cFileName, ".") != 0 && strcmp(findData.cFileName, "..") != 0) {
                string fullPath = path + "\\" + findData.cFileName;

                if (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    ScanDirectory(fullPath, files);
                }
                else {
                    files.push_back(fullPath);
                }
            }
        } while (FindNextFileA(hFind, &findData) != 0);

        FindClose(hFind);
    }

    static bool CopyFile(const string& from, const string& to) {
        return ::CopyFileA(from.c_str(), to.c_str(), FALSE) != 0;
    }

    static bool MoveFile(const string& from, const string& to) {
        return ::MoveFileA(from.c_str(), to.c_str()) != 0;
    }

    static bool DeleteFile(const string& path) {
        return ::DeleteFileA(path.c_str()) != 0;
    }

    static string GetFileSizeFormatted(const string& path) {
        WIN32_FILE_ATTRIBUTE_DATA fileInfo;
        if (GetFileAttributesExA(path.c_str(), GetFileExInfoStandard, &fileInfo)) {
            ULONGLONG fileSize = (static_cast<ULONGLONG>(fileInfo.nFileSizeHigh) << 32) | fileInfo.nFileSizeLow;

            if (fileSize < 1024) return to_string(fileSize) + " B";
            else if (fileSize < 1048576) return to_string(fileSize / 1024) + " KB";
            else return to_string(fileSize / 1048576) + " MB";
        }
        return "Unknown";
    }
};

// ==================== USER INTERACTION UTILITIES ====================
class UserInteraction {
public:
    static bool AskForConfirmation(const string& message) {
        cout << "\n" << message << " (y/n): ";
        string response;
        getline(cin, response);
        return (response == "y" || response == "Y" || response == "yes");
    }

    static int AskForAction(const string& threatName, const string& filePath) {
        cout << "\n=== THREAT DETECTED ===" << endl;
        cout << "Type: " << threatName << endl;
        cout << "File: " << filePath << endl;
        cout << "Choose action:" << endl;
        cout << "1. Delete file" << endl;
        cout << "2. Quarantine file" << endl;
        cout << "3. Ignore" << endl;
        cout << "4. Ignore all similar threats" << endl;
        cout << "Your choice (1-4): ";

        string input;
        getline(cin, input);

        try {
            return stoi(input);
        } catch (...) {
            return 3;
        }
    }

    static void ShowWarning(const string& message) {
        cout << "\n[WARNING] " << message << endl;
    }

    static void ShowInfo(const string& message) {
        cout << "[INFO] " << message << endl;
    }
};

// ==================== SIGNATURE SCANNER CLASS ====================
class SignatureScanner {
private:
    vector<vector<BYTE>> virusSignatures;
    map<string, string> malwareDatabase;
    set<string> ignoredThreats;

public:
    SignatureScanner() {
        LoadSignatures();
        LoadMalwareDatabase();
    }

    void LoadSignatures() {
        vector<BYTE> signature1 = { 0xE8, 0x00, 0x00, 0x00, 0x00, 0x58, 0x83 };
        vector<BYTE> signature2 = { 0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x20 };
        vector<BYTE> signature3 = { 0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00 };
        vector<BYTE> signature4 = { 0x68, 0x65, 0x6C, 0x6C, 0x6F, 0x20, 0x77, 0x6F, 0x72, 0x6C, 0x64 };

        virusSignatures.push_back(signature1);
        virusSignatures.push_back(signature2);
        virusSignatures.push_back(signature3);
        virusSignatures.push_back(signature4);
    }

    void LoadMalwareDatabase() {
        malwareDatabase["malware.exe"] = "Trojan.Win32.Generic";
        malwareDatabase["virus.dll"] = "Worm.Win32.Autorun";
        malwareDatabase["trojan.exe"] = "Backdoor.Win32.RemoteAccess";
        malwareDatabase["keylogger.exe"] = "Spyware.Win32.Keylogger";
        malwareDatabase["ransomware.exe"] = "Ransom.Win32.Cryptolocker";
    }

    void IgnoreThreat(const string& threatName) {
        ignoredThreats.insert(threatName);
    }

    struct ScanResult {
        bool isInfected;
        string malwareName;
        string filePath;
    };

    ScanResult ScanFile(const string& filePath) {
        ScanResult result;
        result.filePath = filePath;
        result.isInfected = false;

        string fileName = FileSystemHelper::GetFileName(filePath);
        if (malwareDatabase.find(fileName) != malwareDatabase.end()) {
            string threatName = malwareDatabase[fileName];
            if (ignoredThreats.find(threatName) != ignoredThreats.end()) {
                return result;
            }
            result.isInfected = true;
            result.malwareName = threatName;
            return result;
        }

        ifstream file(filePath, ios::binary);
        if (!file) return result;

        file.seekg(0, ios::end);
        size_t fileSize = file.tellg();
        file.seekg(0, ios::beg);

        size_t readSize = (fileSize > 1048576) ? 1048576 : fileSize;
        vector<char> buffer(readSize);
        file.read(buffer.data(), readSize);

        for (const auto& signature : virusSignatures) {
            if (ContainsSignature(buffer, signature)) {
                string threatName = "Unknown.Malware.Signature";
                if (ignoredThreats.find(threatName) != ignoredThreats.end()) {
                    return result;
                }
                result.isInfected = true;
                result.malwareName = threatName;
                return result;
            }
        }

        return result;
    }

    vector<ScanResult> ScanDirectory(const string& path) {
        vector<ScanResult> results;
        vector<string> files;
        FileSystemHelper::ScanDirectory(path, files);

        cout << "[SCANNING] Found " << files.size() << " files in " << path << endl;

        int scanned = 0;
        for (const auto& file : files) {
            bool excluded = false;
            for (const auto& exclusion : config.scanExclusions) {
                if (file.find(exclusion) != string::npos) {
                    excluded = true;
                    break;
                }
            }
            if (excluded) continue;

            ScanResult result = ScanFile(file);
            if (result.isInfected) {
                results.push_back(result);
            }
            scanned++;

            if (scanned % 100 == 0) {
                cout << "[PROGRESS] Scanned " << scanned << " files..." << endl;
            }
        }

        return results;
    }

private:
    bool ContainsSignature(const vector<char>& buffer, const vector<BYTE>& signature) {
        if (signature.size() > buffer.size()) return false;

        for (size_t i = 0; i <= buffer.size() - signature.size(); ++i) {
            bool found = true;
            for (size_t j = 0; j < signature.size(); ++j) {
                if (static_cast<BYTE>(buffer[i + j]) != signature[j]) {
                    found = false;
                    break;
                }
            }
            if (found) return true;
        }
        return false;
    }
};

// ==================== MONITOR WINDOW ====================
class MonitorWindow {
private:
    ThreatReceiver threatReceiver;
    set<string> autoIgnoredThreats;
    bool isRunning;

public:
    MonitorWindow() : isRunning(false) {}

    void Show() {
        // Create new console window for monitor
        if (AllocConsole()) {
            FILE* fDummy;
            freopen_s(&fDummy, "CONOUT$", "w", stdout);
            freopen_s(&fDummy, "CONIN$", "r", stdin);
            SetConsoleTitleA("Antivirus Monitor - Real-time Protection");
        }

        cout << R"(
    ___    __  __   ____   _   _   _   _   _____   __   __   ___    ___   _   _   _____   _   _   _____
   / _ \  |  \/  | |  _ \ | | | | | \ | | |_   _|  \ \ / /  / _ \  | _ ) | | | | |_   _| | | | | |_   _|
  | | | | | |\/| | | | | || | | | |  \| |   | |     \ V /  | | | | | _ \ | |_| |   | |   | |_| |   | |
  | |_| | | |  | | | |_| || |_| | | |\  |   | |      | |   | |_| | |   / |  _  |   | |   |  _  |   | |
   \___/  |_|  |_| |____/  \___/  |_| \_|   |_|      |_|    \___/  |_|_\ |_| |_|   |_|   |_| |_|   |_|

        )" << endl;

        cout << "\n=== REAL-TIME MONITOR ACTIVE ===" << endl;
        cout << "Monitoring started at: " << GetCurrentTime() << endl;
        cout << "Auto quarantine: " << (config.autoQuarantine ? "ENABLED" : "DISABLED") << endl;
        cout << "Monitoring paths:" << endl;
        cout << "  - C:\\Windows\\Temp\\" << endl;
        cout << "  - " << GetUserTempPath();
        cout << "  - " << GetDownloadsPath();
        cout << "\nWaiting for threats..." << endl;

        if (!threatReceiver.CreatePipe()) {
            cout << "[ERROR] Failed to create threat communication pipe" << endl;
            return;
        }

        isRunning = true;
        MonitorLoop();
    }

    bool QuarantineFile(const string& filePath) {
        string quarantineDir = "C:\\AntivirusQuarantine\\";
        FileSystemHelper::CreateDirectoryRecursive(quarantineDir);

        string fileName = FileSystemHelper::GetFileName(filePath);
        string newPath = quarantineDir + fileName;

        if (FileSystemHelper::MoveFile(filePath, newPath)) {
            cout << "[QUARANTINE] File quarantined: " << newPath << " at " << GetCurrentTime() << endl;

            ofstream log(quarantineDir + "quarantine.log", ios::app);
            if (log) {
                log << "File: " << fileName << " | Original Path: " << filePath
                    << " | Time: " << GetCurrentTime() << endl;
            }
            return true;
        } else {
            cout << "[ERROR] Failed to quarantine file: " << filePath << endl;
            return false;
        }
    }

    bool DeleteFile(const string& filePath) {
        if (FileSystemHelper::DeleteFile(filePath)) {
            cout << "[DELETION] File deleted: " << filePath << " at " << GetCurrentTime() << endl;
            return true;
        } else {
            cout << "[ERROR] Failed to delete file: " << filePath << endl;
            return false;
        }
    }

    void Stop() {
        isRunning = false;
        threatReceiver.Close();
    }

private:
    void MonitorLoop() {
        while (isRunning) {
            string malwareName, filePath;
            if (threatReceiver.WaitForThreat(malwareName, filePath)) {
                HandleThreat(malwareName, filePath);
            } else {
                this_thread::sleep_for(chrono::milliseconds(100));
            }
        }
    }

    void HandleThreat(const string& malwareName, const string& filePath) {
        cout << "\n[REALTIME] Threat detected at " << GetCurrentTime() << endl;
        cout << "  Type: " << malwareName << endl;
        cout << "  File: " << filePath << endl;

        if (autoIgnoredThreats.find(malwareName) != autoIgnoredThreats.end()) {
            cout << "  [ACTION] Threat ignored (auto-ignore)" << endl;
            return;
        }

        if (config.autoQuarantine) {
            cout << "  [ACTION] Auto-quarantining file..." << endl;
            QuarantineFile(filePath);
        } else {
            cout << "  [ACTION] Threat logged (auto-quarantine disabled)" << endl;
        }
    }

    string GetUserTempPath() {
        char tempPath[MAX_PATH];
        if (GetTempPathA(MAX_PATH, tempPath)) {
            return string(tempPath);
        }
        return "C:\\Windows\\Temp\\";
    }

    string GetDownloadsPath() {
        char path[MAX_PATH];
        if (SHGetFolderPathA(NULL, CSIDL_PROFILE, NULL, 0, path) == S_OK) {
            return string(path) + "\\Downloads\\";
        }
        return "C:\\Users\\Downloads\\";
    }

    string GetCurrentTime() {
        auto now = chrono::system_clock::now();
        auto time_t = chrono::system_clock::to_time_t(now);
        stringstream ss;
        ss << put_time(localtime(&time_t), "%Y-%m-%d %H:%M:%S");
        return ss.str();
    }
};

// ==================== REAL-TIME MONITOR ====================
class RealTimeMonitor {
private:
    SignatureScanner scanner;
    set<string> monitoredPaths;
    ThreatNotification notifier;
    thread monitorThread;
    bool isMonitoring;

public:
    RealTimeMonitor() : isMonitoring(false) {}

    ~RealTimeMonitor() {
        StopMonitoring();
    }

    void StartMonitoring() {
        if (isMonitoring) return;

        // Connect to monitor window
        if (!notifier.ConnectToMonitor()) {
            cout << "[ERROR] Failed to connect to monitor window" << endl;
            return;
        }

        monitoredPaths.insert("C:\\Windows\\Temp\\");
        monitoredPaths.insert(GetUserTempPath());
        monitoredPaths.insert(GetDownloadsPath());

        isMonitoring = true;
        monitorThread = thread(&RealTimeMonitor::MonitorLoop, this);

        cout << "[PROTECTION] Real-time monitoring started" << endl;
    }

    void StopMonitoring() {
        if (isMonitoring) {
            isMonitoring = false;
            if (monitorThread.joinable()) {
                monitorThread.join();
            }
            notifier.Close();
        }
    }

    void HandleThreat(const SignatureScanner::ScanResult& threat) {
        if (!notifier.SendThreat(threat.malwareName, threat.filePath)) {
            cout << "[ERROR] Failed to send threat notification" << endl;
        }
    }

private:
    void MonitorLoop() {
        while (isMonitoring) {
            for (const auto& path : monitoredPaths) {
                ScanDirectory(path);
            }
            this_thread::sleep_for(chrono::seconds(30));
        }
    }

    void ScanDirectory(const string& path) {
        if (!FileSystemHelper::DirectoryExists(path)) return;

        vector<string> files;
        FileSystemHelper::ScanDirectory(path, files);

        for (const auto& file : files) {
            if (!isMonitoring) break;

            auto result = scanner.ScanFile(file);
            if (result.isInfected) {
                HandleThreat(result);
            }
        }
    }

    string GetUserTempPath() {
        char tempPath[MAX_PATH];
        if (GetTempPathA(MAX_PATH, tempPath)) {
            return string(tempPath);
        }
        return "C:\\Windows\\Temp\\";
    }

    string GetDownloadsPath() {
        char path[MAX_PATH];
        if (SHGetFolderPathA(NULL, CSIDL_PROFILE, NULL, 0, path) == S_OK) {
            return string(path) + "\\Downloads\\";
        }
        return "C:\\Users\\Downloads\\";
    }
};

// ==================== PROCESS SCANNER ====================
class ProcessScanner {
public:
    struct ProcessInfo {
        string name;
        DWORD pid;
        string path;
    };

    vector<ProcessInfo> ScanRunningProcesses() {
        vector<ProcessInfo> suspiciousProcesses;
        HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);

        if (hSnapshot == INVALID_HANDLE_VALUE) return suspiciousProcesses;

        PROCESSENTRY32 pe32;
        pe32.dwSize = sizeof(PROCESSENTRY32);

        if (Process32First(hSnapshot, &pe32)) {
            do {
                ProcessInfo info;
                info.name = pe32.szExeFile;
                info.pid = pe32.th32ProcessID;
                info.path = GetProcessPath(pe32.th32ProcessID);

                if (IsSuspiciousProcess(info)) {
                    suspiciousProcesses.push_back(info);
                }
            } while (Process32Next(hSnapshot, &pe32));
        }

        CloseHandle(hSnapshot);
        return suspiciousProcesses;
    }

    bool TerminateProcess(DWORD pid) {
        if (!UserInteraction::AskForConfirmation("Are you sure you want to terminate process PID " + to_string(pid) + "?")) {
            return false;
        }

        HANDLE hProcess = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
        if (hProcess) {
            BOOL result = ::TerminateProcess(hProcess, 0);
            CloseHandle(hProcess);
            return result != 0;
        }
        return false;
    }

    void HandleSuspiciousProcesses(const vector<ProcessInfo>& processes) {
        for (const auto& process : processes) {
            cout << "[PROCESS] Suspicious process: " << process.name
                 << " (PID: " << process.pid << ")" << endl;

            if (UserInteraction::AskForConfirmation("Terminate process " + process.name + "?")) {
                if (TerminateProcess(process.pid)) {
                    UserInteraction::ShowInfo("Process terminated: " + process.name);
                } else {
                    UserInteraction::ShowWarning("Failed to terminate process: " + process.name);
                }
            }
        }
    }

private:
    bool IsSuspiciousProcess(const ProcessInfo& process) {
        vector<string> suspiciousNames = {
            "malware.exe", "virus.exe", "trojan.exe", "spyware.exe",
            "keylogger.exe", "ransomware.exe", "miner.exe", "bot.exe"
        };

        string name = process.name;
        transform(name.begin(), name.end(), name.begin(), ::tolower);

        for (const auto& suspicious : suspiciousNames) {
            if (name.find(suspicious) != string::npos) {
                return true;
            }
        }

        if (process.path.empty() && process.name != "System") return true;
        if (IsHiddenProcess(process.pid)) return true;

        return false;
    }

    string GetProcessPath(DWORD pid) {
        HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        if (hProcess) {
            char path[MAX_PATH];
            if (GetModuleFileNameExA(hProcess, NULL, path, MAX_PATH)) {
                CloseHandle(hProcess);
                return string(path);
            }
            CloseHandle(hProcess);
        }
        return "";
    }

    bool IsHiddenProcess(DWORD pid) {
        HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!hProcess) return true;

        CloseHandle(hProcess);
        return false;
    }
};

// ==================== STARTUP SCANNER ====================
class StartupScanner {
public:
    struct StartupItem {
        string name;
        string path;
        string location;
    };

    vector<StartupItem> ScanAutoRun() {
        vector<StartupItem> suspiciousItems;

        CheckRegistryAutoRun(HKEY_CURRENT_USER, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", suspiciousItems);
        CheckRegistryAutoRun(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", suspiciousItems);
        CheckStartupFolder(suspiciousItems);

        return suspiciousItems;
    }

    bool RemoveStartupItem(const StartupItem& item) {
        if (!UserInteraction::AskForConfirmation("Remove startup item '" + item.name + "'?")) {
            return false;
        }

        if (item.location == "HKCU_Run" || item.location == "HKLM_Run") {
            HKEY hKey = (item.location == "HKCU_Run") ? HKEY_CURRENT_USER : HKEY_LOCAL_MACHINE;
            HKEY hRegistryKey;
            if (RegOpenKeyExA(hKey, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", 0, KEY_WRITE, &hRegistryKey) == ERROR_SUCCESS) {
                LONG deleteResult = RegDeleteValueA(hRegistryKey, item.name.c_str());
                RegCloseKey(hRegistryKey);
                return (deleteResult == ERROR_SUCCESS);
            }
        }
        else if (item.location == "StartupFolder") {
            return FileSystemHelper::DeleteFile(item.path);
        }
        return false;
    }

    void HandleSuspiciousStartupItems(const vector<StartupItem>& items) {
        for (const auto& item : items) {
            cout << "[STARTUP] " << item.name << " -> " << item.path << endl;

            if (UserInteraction::AskForConfirmation("Remove startup item '" + item.name + "'?")) {
                if (RemoveStartupItem(item)) {
                    UserInteraction::ShowInfo("Startup item removed: " + item.name);
                } else {
                    UserInteraction::ShowWarning("Failed to remove startup item: " + item.name);
                }
            }
        }
    }

private:
    void CheckRegistryAutoRun(HKEY hKey, const char* subKey, vector<StartupItem>& items) {
        HKEY hRegistryKey;
        if (RegOpenKeyExA(hKey, subKey, 0, KEY_READ, &hRegistryKey) == ERROR_SUCCESS) {
            DWORD index = 0;
            char valueName[256];
            BYTE valueData[1024];
            DWORD valueNameSize, valueDataSize, type;

            while (true) {
                valueNameSize = sizeof(valueName);
                valueDataSize = sizeof(valueData);

                LONG result = RegEnumValueA(hRegistryKey, index, valueName, &valueNameSize,
                    NULL, &type, valueData, &valueDataSize);

                if (result == ERROR_NO_MORE_ITEMS) break;
                if (result == ERROR_SUCCESS && type == REG_SZ) {
                    StartupItem item;
                    item.name = valueName;
                    item.path = reinterpret_cast<char*>(valueData);
                    item.location = (hKey == HKEY_CURRENT_USER) ? "HKCU_Run" : "HKLM_Run";

                    if (IsSuspiciousStartupItem(item)) {
                        items.push_back(item);
                    }
                }
                index++;
            }
            RegCloseKey(hRegistryKey);
        }
    }

    void CheckStartupFolder(vector<StartupItem>& items) {
        char startupPath[MAX_PATH] = { 0 };
        if (SHGetFolderPathA(NULL, CSIDL_STARTUP, NULL, 0, startupPath) == S_OK) {
            vector<string> files;
            FileSystemHelper::ScanDirectory(startupPath, files);

            for (const auto& file : files) {
                StartupItem item;
                item.name = FileSystemHelper::GetFileName(file);
                item.path = file;
                item.location = "StartupFolder";

                if (IsSuspiciousStartupItem(item)) {
                    items.push_back(item);
                }
            }
        }
    }

    bool IsSuspiciousStartupItem(const StartupItem& item) {
        vector<string> suspiciousKeywords = {
            "update", "service", "helper", "loader", "client"
        };

        string name = item.name;
        transform(name.begin(), name.end(), name.begin(), ::tolower);

        for (const auto& keyword : suspiciousKeywords) {
            if (name.find(keyword) != string::npos) {
                return true;
            }
        }

        if (item.path.find("Temp") != string::npos ||
            item.path.find("temp") != string::npos) {
            return true;
        }

        return false;
    }
};

// ==================== MAIN ANTIVIRUS CLASS ====================
class Antivirus {
private:
    SignatureScanner signatureScanner;
    RealTimeMonitor realTimeMonitor;
    ProcessScanner processScanner;
    StartupScanner startupScanner;
    MonitorWindow monitorWindow;
    thread monitorWindowThread;

public:
    void Initialize() {
        cout << "=== ANTIVIRUS INITIALIZATION ===" << endl;

        config.autoQuarantine = UserInteraction::AskForConfirmation(
            "Enable automatic quarantine for threats? (Not recommended)");

        // Start monitor window in separate thread
        if (config.enableRealTimeMonitoring) {
            StartMonitorWindow();
            realTimeMonitor.StartMonitoring();
            cout << "[OK] Real-time monitoring activated" << endl;
        }
    }

    void RunQuickScan() {
        cout << "\n=== QUICK SCAN ===" << endl;

        auto startTime = chrono::steady_clock::now();

        vector<string> scanPaths = {
            "C:\\Windows\\Temp\\",
            GetUserTempPath(),
            GetDownloadsPath()
        };

        int threatsFound = 0;

        for (const auto& path : scanPaths) {
            auto results = signatureScanner.ScanDirectory(path);
            threatsFound += results.size();

            for (const auto& threat : results) {
                cout << "\n[THREAT] Detected: " << threat.malwareName
                     << " in file: " << threat.filePath << endl;
                HandleThreat(threat);
            }
        }

        auto suspiciousProcesses = processScanner.ScanRunningProcesses();
        threatsFound += suspiciousProcesses.size();
        processScanner.HandleSuspiciousProcesses(suspiciousProcesses);

        auto startupItems = startupScanner.ScanAutoRun();
        threatsFound += startupItems.size();
        startupScanner.HandleSuspiciousStartupItems(startupItems);

        auto endTime = chrono::steady_clock::now();
        auto duration = chrono::duration_cast<chrono::seconds>(endTime - startTime);

        cout << "\n[COMPLETED] Quick scan finished in "
             << duration.count() << " seconds" << endl;
        cout << "[RESULT] Threats found: " << threatsFound << endl;
    }

    void RunFullScan() {
        cout << "\n=== FULL SCAN ===" << endl;

        if (!UserInteraction::AskForConfirmation("Full scan may take a long time. Continue?")) {
            return;
        }

        auto startTime = chrono::steady_clock::now();

        vector<string> drives = GetAvailableDrives();
        int threatsFound = 0;

        for (const auto& drive : drives) {
            cout << "[SCANNING] Drive: " << drive << endl;
            auto results = signatureScanner.ScanDirectory(drive);
            threatsFound += results.size();

            for (const auto& threat : results) {
                cout << "\n[THREAT] Detected: " << threat.malwareName
                     << " in file: " << threat.filePath << endl;
                HandleThreat(threat);
            }
        }

        auto suspiciousProcesses = processScanner.ScanRunningProcesses();
        threatsFound += suspiciousProcesses.size();
        processScanner.HandleSuspiciousProcesses(suspiciousProcesses);

        auto startupItems = startupScanner.ScanAutoRun();
        threatsFound += startupItems.size();
        startupScanner.HandleSuspiciousStartupItems(startupItems);

        auto endTime = chrono::steady_clock::now();
        auto duration = chrono::duration_cast<chrono::seconds>(endTime - startTime);

        cout << "\n[COMPLETED] Full scan finished in "
             << duration.count() << " seconds" << endl;
        cout << "[RESULT] Threats found: " << threatsFound << endl;
    }

    void StartRealTimeProtection() {
        if (!config.enableRealTimeMonitoring) {
            StartMonitorWindow();
            config.enableRealTimeMonitoring = true;
        }
        realTimeMonitor.StartMonitoring();
        cout << "[PROTECTION] Real-time protection activated" << endl;
    }

    void StopRealTimeProtection() {
        realTimeMonitor.StopMonitoring();
        monitorWindow.Stop();
        if (monitorWindowThread.joinable()) {
            monitorWindowThread.join();
        }
        config.enableRealTimeMonitoring = false;
        cout << "[PROTECTION] Real-time protection stopped" << endl;
    }

    void ShowSystemInfo() {
        cout << "\n=== SYSTEM INFORMATION ===" << endl;
        cout << "User: " << GetCurrentUser() << endl;
        cout << "Temp directory: " << GetUserTempPath() << endl;
        cout << "Downloads: " << GetDownloadsPath() << endl;

        MEMORYSTATUSEX memInfo;
        memInfo.dwLength = sizeof(memInfo);
        if (GlobalMemoryStatusEx(&memInfo)) {
            cout << "RAM: " << (memInfo.ullTotalPhys / 1024 / 1024) << " MB" << endl;
        }
    }

    void CleanSystem() {
        cout << "\n=== SYSTEM CLEANUP ===" << endl;

        if (!UserInteraction::AskForConfirmation("Clean system temporary files?")) {
            return;
        }

        CleanDirectory("C:\\Windows\\Temp\\");
        CleanDirectory(GetUserTempPath());

        cout << "[CLEANUP] Temporary files deleted" << endl;
    }

    void ToggleAutoQuarantine() {
        config.autoQuarantine = !config.autoQuarantine;
        cout << "[SETTING] Auto quarantine: "
             << (config.autoQuarantine ? "ENABLED" : "DISABLED") << endl;
    }

    ~Antivirus() {
        StopRealTimeProtection();
    }

private:
    void StartMonitorWindow() {
        monitorWindowThread = thread(&MonitorWindow::Show, &monitorWindow);
        // Give the monitor window time to initialize
        this_thread::sleep_for(chrono::milliseconds(500));
    }

    void HandleThreat(const SignatureScanner::ScanResult& threat) {
        if (config.enableRealTimeMonitoring) {
            realTimeMonitor.HandleThreat(threat);
        } else {
            // Handle threat directly in main window if real-time monitoring is off
            int action = UserInteraction::AskForAction(threat.malwareName, threat.filePath);
            ProcessThreatAction(action, threat);
        }
    }

    void ProcessThreatAction(int action, const SignatureScanner::ScanResult& threat) {
        switch (action) {
            case 1:
                if (UserInteraction::AskForConfirmation("Are you sure you want to delete the file?")) {
                    FileSystemHelper::DeleteFile(threat.filePath);
                }
                break;
            case 2:
                if (UserInteraction::AskForConfirmation("Are you sure you want to quarantine the file?")) {
                    QuarantineFile(threat.filePath);
                }
                break;
            case 3:
                UserInteraction::ShowInfo("Threat ignored: " + threat.malwareName);
                break;
            case 4:
                signatureScanner.IgnoreThreat(threat.malwareName);
                UserInteraction::ShowInfo("All threats of type '" + threat.malwareName + "' will be ignored");
                break;
        }
    }

    bool QuarantineFile(const string& filePath) {
        string quarantineDir = "C:\\AntivirusQuarantine\\";
        FileSystemHelper::CreateDirectoryRecursive(quarantineDir);

        string fileName = FileSystemHelper::GetFileName(filePath);
        string newPath = quarantineDir + fileName;

        if (FileSystemHelper::MoveFile(filePath, newPath)) {
            cout << "[QUARANTINE] File quarantined: " << newPath << endl;
            return true;
        } else {
            cout << "[ERROR] Failed to quarantine file: " << filePath << endl;
            return false;
        }
    }

    vector<string> GetAvailableDrives() {
        vector<string> drives;
        DWORD driveMask = GetLogicalDrives();

        for (char drive = 'A'; drive <= 'Z'; drive++) {
            if (driveMask & 1) {
                string drivePath = string(1, drive) + ":\\";
                drives.push_back(drivePath);
            }
            driveMask >>= 1;
        }

        return drives;
    }

    string GetUserTempPath() {
        char tempPath[MAX_PATH];
        if (GetTempPathA(MAX_PATH, tempPath)) {
            return string(tempPath);
        }
        return "C:\\Windows\\Temp\\";
    }

    string GetDownloadsPath() {
        char path[MAX_PATH];
        if (SHGetFolderPathA(NULL, CSIDL_PROFILE, NULL, 0, path) == S_OK) {
            return string(path) + "\\Downloads\\";
        }
        return "C:\\Users\\Downloads\\";
    }

    string GetCurrentUser() {
        char username[256];
        DWORD size = sizeof(username);
        GetUserNameA(username, &size);
        return string(username);
    }

    void CleanDirectory(const string& path) {
        if (!FileSystemHelper::DirectoryExists(path)) return;

        vector<string> files;
        FileSystemHelper::ScanDirectory(path, files);

        int deletedCount = 0;
        for (const auto& file : files) {
            if (file.find(".tmp") != string::npos ||
                file.find(".temp") != string::npos) {
                if (FileSystemHelper::DeleteFile(file)) {
                    deletedCount++;
                }
            }
        }

        cout << "[CLEANUP] Deleted files: " << deletedCount << " from " << path << endl;
    }
};

// ==================== USER INTERFACE ====================
void ShowMenu() {
    cout << "\n=== MY ANTIFIY ===" << endl;
    cout << "1. Quick scan" << endl;
    cout << "2. Full scan" << endl;
    cout << "3. Start real-time protection" << endl;
    cout << "4. Stop real-time protection" << endl;
    cout << "5. System information" << endl;
    cout << "6. System cleanup" << endl;
    cout << "7. Auto quarantine settings" << endl;
    cout << "8. Exit" << endl;
    cout << "Choose option: ";
}

void ShowHeader() {
    cout << R"(
    ___    __  __   ____   _   _   _   _   _____   __   __
  /  _  \ |  \/  | |  _ \ | | | | | \ | | |_   _|  \ \ / /
  | | | | | |\/| | | | | || | | | |  \| |   | |     \ V /
  | |_| | | |  | | | |_| || |_| | | |\  |   | |      | |
  \ ___ / |_|  |_| |____/  \___/  |_| \_|   |_|      |_|

    )" << endl;
}

int main() {
    ShowHeader();

    Antivirus antivirus;
    antivirus.Initialize();

    int choice;
    do {
        ShowMenu();
        string input;
        getline(cin, input);

        try {
            choice = stoi(input);
        } catch (...) {
            choice = 0;
        }

        switch (choice) {
        case 1:
            antivirus.RunQuickScan();
            break;
        case 2:
            antivirus.RunFullScan();
            break;
        case 3:
            antivirus.StartRealTimeProtection();
            break;
        case 4:
            antivirus.StopRealTimeProtection();
            break;
        case 5:
            antivirus.ShowSystemInfo();
            break;
        case 6:
            antivirus.CleanSystem();
            break;
        case 7:
            antivirus.ToggleAutoQuarantine();
            break;
        case 8:
            cout << "Exiting program..." << endl;
            break;
        default:
            cout << "Invalid choice!" << endl;
        }

        if (choice != 8) {
            cout << "\nPress Enter to continue...";
            cin.ignore();
        }

    } while (choice != 8);

    return 0;
}
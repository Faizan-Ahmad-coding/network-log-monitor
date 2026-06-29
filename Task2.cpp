/**
 * ============================================================================
 * Network Monitoring & Log Analysis System (C++11 Compatible)
 * ============================================================================
 * Fixed for Dev-C++ / Old MinGW (No C++17 features)
 * ============================================================================
 */

#include <iostream>
#include <fstream>
#include <sstream>
#include <vector>
#include <string>
#include <map>
#include <unordered_map>
#include <set>
#include <unordered_set>
#include <algorithm>
#include <iomanip>
#include <chrono>
#include <ctime>
#include <thread>
#include <mutex>
#include <cstdio>
#include <cstring>

using namespace std;

// ============================================================================
// 1. CORE DATA STRUCTURES
// ============================================================================

struct NetworkLog {
    string timestamp;
    string sourceIP;
    string destIP;
    string eventType;
    int         statusCode;
    string message;
    time_t parsedTime;
    bool isValid;
    
    NetworkLog() : statusCode(0), parsedTime(0), isValid(true) {}
};

struct Alert {
    string alertID;
    string alertType;
    string severity;
    string description;
    string timestamp;
    string sourceIP;
};

struct Report {
    string generatedDate;
    string analysisSummary;
    vector<Alert> securityFindings;
    vector<string> recommendations;
    map<string, string> statistics;
};

struct AnalysisStats {
    size_t totalRequests;
    size_t uniqueIPs;
    size_t errorCount;
    vector<pair<string, size_t> > topActiveIPs;
    vector<pair<string, size_t> > topEventTypes;
    map<string, size_t> hourlyActivity;
    map<string, size_t> statusCodeDist;
    
    AnalysisStats() : totalRequests(0), uniqueIPs(0), errorCount(0) {}
};

// ============================================================================
// 2. CONFIGURATION & RULES
// ============================================================================

class Config {
public:
    size_t maxRequestsPerIP;
    size_t failedLoginThreshold;
    size_t trafficSpikeThreshold;
    size_t timeWindowSeconds;
    unordered_set<string> blockedIPs;
    vector<string> customRules;
    
    Config() : maxRequestsPerIP(100), failedLoginThreshold(5), 
               trafficSpikeThreshold(1000), timeWindowSeconds(300) {
        blockedIPs.insert("192.168.255.255");
        blockedIPs.insert("10.0.0.99");
        blockedIPs.insert("172.16.0.1");
    }
    
    bool loadFromFile(const string& filename) {
        ifstream file(filename.c_str());
        if (!file.is_open()) return false;
        string line;
        while (getline(file, line)) {
            if (line.empty() || line[0] == '#') continue;
            istringstream iss(line);
            string key, val;
            if (getline(iss, key, '=') && getline(iss, val)) {
                key = trim(key);
                val = trim(val);
                if (val.empty()) continue;
                if (key == "maxRequestsPerIP") maxRequestsPerIP = stoul(val);
                else if (key == "failedLoginThreshold") failedLoginThreshold = stoul(val);
                else if (key == "trafficSpikeThreshold") trafficSpikeThreshold = stoul(val);
                else if (key == "timeWindowSeconds") timeWindowSeconds = stoul(val);
                else if (key == "blockedIP") blockedIPs.insert(val);
                else if (key == "customRule") customRules.push_back(val);
            }
        }
        return true;
    }
    
private:
    string trim(const string& s) {
        size_t start = s.find_first_not_of(" \t\r\n");
        if (start == string::npos) return "";
        size_t end = s.find_last_not_of(" \t\r\n");
        return s.substr(start, end - start + 1);
    }
};

// ============================================================================
// 3. UTILITY FUNCTIONS
// ============================================================================

class Utils {
public:
    static vector<string> split(const string& s, char delimiter) {
        vector<string> tokens;
        string token;
        istringstream tokenStream(s);
        while (getline(tokenStream, token, delimiter)) {
            tokens.push_back(token);
        }
        return tokens;
    }
    
    static string trim(const string& s) {
        size_t start = s.find_first_not_of(" \t\r\n");
        if (start == string::npos) return "";
        size_t end = s.find_last_not_of(" \t\r\n");
        return s.substr(start, end - start + 1);
    }
    
    static time_t parseTimestamp(const string& ts) {
        int y, m, d, H, M, S;
        if (sscanf(ts.c_str(), "%d-%d-%d %d:%d:%d", &y, &m, &d, &H, &M, &S) != 6) return 0;
        tm tms;
        memset(&tms, 0, sizeof(tms));
        tms.tm_year = y - 1900;
        tms.tm_mon = m - 1;
        tms.tm_mday = d;
        tms.tm_hour = H;
        tms.tm_min = M;
        tms.tm_sec = S;
        tms.tm_isdst = -1;
        return mktime(&tms);
    }
    
    static string currentTimestamp() {
        time_t now_time = time(NULL);
        tm* tms = localtime(&now_time);
        char buf[64];
        strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", tms);
        return string(buf);
    }
    
    static string generateID(const string& prefix) {
        static mutex mtx;
        static size_t counter = 0;
        lock_guard<mutex> lock(mtx);
        ostringstream oss;
        oss << prefix << "_" << (++counter) << "_" << nowSeconds();
        return oss.str();
    }
    
    static bool isErrorStatus(int code) {
        return code >= 400 || code == 0;
    }
    
    static bool ipMatches(const string& ip, const string& pattern) {
        if (pattern == "*") return true;
        if (ip == pattern) return true;
        if (pattern.size() > 0 && pattern[pattern.size() - 1] == '*') {
            string base = pattern.substr(0, pattern.size() - 1);
            return ip.compare(0, base.size(), base) == 0;
        }
        return false;
    }
    
private:
    static long long nowSeconds() {
        return time(NULL);
    }
};

// ============================================================================
// 4. LOG PARSER
// ============================================================================

class LogParser {
public:
    vector<NetworkLog> parseFile(const string& filename, size_t& errorCount) {
        ifstream file(filename.c_str());
        if (!file.is_open()) {
            throw runtime_error("Failed to open log file: " + filename);
        }
        
        vector<string> lines;
        string line;
        while (getline(file, line)) {
            if (!line.empty()) lines.push_back(line);
        }
        
        errorCount = 0;
        vector<NetworkLog> logs;
        logs.reserve(lines.size());
        
        size_t numThreads = thread::hardware_concurrency();
        if (numThreads == 0) numThreads = 4;
        if (lines.size() < 1000) numThreads = 1;
        
        if (numThreads == 1) {
            for (size_t i = 0; i < lines.size(); ++i) {
                NetworkLog log = parseLine(lines[i]);
                if (!log.isValid) errorCount++;
                logs.push_back(log);
            }
        } else {
            vector<thread> threads;
            vector<vector<NetworkLog> > threadResults(numThreads);
            vector<size_t> threadErrors(numThreads, 0);
            size_t chunkSize = lines.size() / numThreads;
            
            for (size_t t = 0; t < numThreads; ++t) {
                size_t start = t * chunkSize;
                size_t end = (t == numThreads - 1) ? lines.size() : (t + 1) * chunkSize;
                threads.push_back(thread([&, t, start, end]() {
                    for (size_t i = start; i < end; ++i) {
                        NetworkLog log = parseLine(lines[i]);
                        if (!log.isValid) threadErrors[t]++;
                        threadResults[t].push_back(log);
                    }
                }));
            }
            
            for (size_t t = 0; t < threads.size(); ++t) {
                threads[t].join();
            }
            
            for (size_t t = 0; t < numThreads; ++t) {
                errorCount += threadErrors[t];
                logs.insert(logs.end(), threadResults[t].begin(), threadResults[t].end());
            }
        }
        
        sort(logs.begin(), logs.end(), logTimeCompare);
        return logs;
    }
    
    NetworkLog parseLine(const string& line) {
        NetworkLog log;
        vector<string> tokens = Utils::split(line, ',');
        if (tokens.size() < 6) {
            tokens = Utils::split(line, ' ');
            if (tokens.size() < 6) {
                log.isValid = false;
                log.message = line;
                return log;
            }
        }
        
        try {
            log.timestamp   = Utils::trim(tokens[0]);
            log.sourceIP    = Utils::trim(tokens[1]);
            log.destIP      = Utils::trim(tokens[2]);
            log.eventType   = Utils::trim(tokens[3]);
            log.statusCode  = stoi(Utils::trim(tokens[4]).c_str());
            log.message     = Utils::trim(tokens[5]);
            log.parsedTime  = Utils::parseTimestamp(log.timestamp);
            log.isValid     = (log.parsedTime != 0) && !log.sourceIP.empty();
        } catch (...) {
            log.isValid = false;
            log.message = line;
        }
        
        return log;
    }
    
private:
    static bool logTimeCompare(const NetworkLog& a, const NetworkLog& b) {
        return a.parsedTime < b.parsedTime;
    }
};

// ============================================================================
// 5. ANALYZER
// ============================================================================

class Analyzer {
public:
    AnalysisStats analyze(const vector<NetworkLog>& logs) {
        AnalysisStats stats;
        stats.totalRequests = logs.size();
        
        unordered_map<string, size_t> ipCounts;
        unordered_map<string, size_t> eventCounts;
        map<string, size_t> hourCounts;
        map<string, size_t> statusCounts;
        
        for (size_t i = 0; i < logs.size(); ++i) {
            const NetworkLog& log = logs[i];
            if (!log.isValid) continue;
            
            ipCounts[log.sourceIP]++;
            eventCounts[log.eventType]++;
            statusCounts[to_string(log.statusCode)]++;
            
            if (Utils::isErrorStatus(log.statusCode)) {
                stats.errorCount++;
            }
            
            if (log.parsedTime != 0) {
                tm* tms = localtime(&log.parsedTime);
                char buf[32];
                strftime(buf, sizeof(buf), "%Y-%m-%d %H:00", tms);
                hourCounts[string(buf)]++;
            }
        }
        
        stats.uniqueIPs = ipCounts.size();
        
        // Top active IPs
        vector<pair<string, size_t> > ipVec;
        for (unordered_map<string, size_t>::const_iterator it = ipCounts.begin(); it != ipCounts.end(); ++it) {
            ipVec.push_back(make_pair(it->first, it->second));
        }
        sort(ipVec.begin(), ipVec.end(), ipCountCompare);
        if (ipVec.size() > 10) ipVec.resize(10);
        stats.topActiveIPs = ipVec;
        
        // Top event types
        vector<pair<string, size_t> > evtVec;
        for (unordered_map<string, size_t>::const_iterator it = eventCounts.begin(); it != eventCounts.end(); ++it) {
            evtVec.push_back(make_pair(it->first, it->second));
        }
        sort(evtVec.begin(), evtVec.end(), ipCountCompare);
        stats.topEventTypes = evtVec;
        
        stats.hourlyActivity = hourCounts;
        stats.statusCodeDist = statusCounts;
        
        return stats;
    }
    
    void printStats(const AnalysisStats& stats) const {
        cout << "\n+--------------------------------------------------------------+\n";
        cout << "|                    ACTIVITY ANALYSIS SUMMARY                   |\n";
        cout << "+--------------------------------------------------------------+\n";
        cout << "| Total Requests:      " << setw(45) << left << stats.totalRequests << "|\n";
        cout << "| Unique IP Addresses:   " << setw(45) << stats.uniqueIPs << "|\n";
        cout << "| Error Records:         " << setw(45) << stats.errorCount << "|\n";
        cout << "+--------------------------------------------------------------+\n";
        cout << "| TOP 10 MOST ACTIVE IPs                                         |\n";
        cout << "+--------------------------------------------------------------+\n";
        for (size_t i = 0; i < stats.topActiveIPs.size(); ++i) {
            cout << "|  " << setw(30) << stats.topActiveIPs[i].first 
                      << " -> " << setw(30) << stats.topActiveIPs[i].second << " |\n";
        }
        cout << "+--------------------------------------------------------------+\n";
        cout << "| EVENT TYPE DISTRIBUTION                                      |\n";
        cout << "+--------------------------------------------------------------+\n";
        for (size_t i = 0; i < stats.topEventTypes.size(); ++i) {
            cout << "|  " << setw(30) << stats.topEventTypes[i].first 
                      << " -> " << setw(30) << stats.topEventTypes[i].second << " |\n";
        }
        cout << "+--------------------------------------------------------------+\n";
    }
    
private:
    static bool ipCountCompare(const pair<string, size_t>& a, const pair<string, size_t>& b) {
        return a.second > b.second;
    }
};

// ============================================================================
// 6. THREAT DETECTOR
// ============================================================================

class ThreatDetector {
    Config& config;
public:
    explicit ThreatDetector(Config& cfg) : config(cfg) {}
    
    vector<Alert> detect(const vector<NetworkLog>& logs) {
        vector<Alert> alerts;
        mutex alertMutex;
        
        thread t1([&]() {
            vector<Alert> a = detectExcessiveRequests(logs);
            lock_guard<mutex> lock(alertMutex);
            alerts.insert(alerts.end(), a.begin(), a.end());
        });
        
        thread t2([&]() {
            vector<Alert> a = detectFailedLogins(logs);
            lock_guard<mutex> lock(alertMutex);
            alerts.insert(alerts.end(), a.begin(), a.end());
        });
        
        thread t3([&]() {
            vector<Alert> a = detectBlockedIPs(logs);
            lock_guard<mutex> lock(alertMutex);
            alerts.insert(alerts.end(), a.begin(), a.end());
        });
        
        thread t4([&]() {
            vector<Alert> a = detectTrafficSpikes(logs);
            lock_guard<mutex> lock(alertMutex);
            alerts.insert(alerts.end(), a.begin(), a.end());
        });
        
        thread t5([&]() {
            vector<Alert> a = detectCustomRules(logs);
            lock_guard<mutex> lock(alertMutex);
            alerts.insert(alerts.end(), a.begin(), a.end());
        });
        
        t1.join(); t2.join(); t3.join(); t4.join(); t5.join();
        
        sort(alerts.begin(), alerts.end(), alertSeverityCompare);
        return alerts;
    }
    
private:
    static bool alertSeverityCompare(const Alert& a, const Alert& b) {
        int ra = severityRank(a.severity);
        int rb = severityRank(b.severity);
        return ra > rb;
    }
    
    static int severityRank(const string& s) {
        if (s == "CRITICAL") return 4;
        if (s == "HIGH") return 3;
        if (s == "MEDIUM") return 2;
        return 1;
    }
    
    vector<Alert> detectExcessiveRequests(const vector<NetworkLog>& logs) {
        vector<Alert> alerts;
        unordered_map<string, vector<time_t> > ipTimes;
        
        for (size_t i = 0; i < logs.size(); ++i) {
            if (!logs[i].isValid) continue;
            ipTimes[logs[i].sourceIP].push_back(logs[i].parsedTime);
        }
        
        for (unordered_map<string, vector<time_t> >::const_iterator it = ipTimes.begin(); it != ipTimes.end(); ++it) {
            const string& ip = it->first;
            const vector<time_t>& times = it->second;
            if (times.size() < config.maxRequestsPerIP) continue;
            
            for (size_t i = 0; i < times.size(); ++i) {
                size_t count = 0;
                size_t j = i;
                while (j < times.size() && difftime(times[j], times[i]) <= (double)config.timeWindowSeconds) {
                    count++;
                    j++;
                }
                if (count >= config.maxRequestsPerIP) {
                    Alert a;
                    a.alertID = Utils::generateID("ALERT");
                    a.alertType = "ExcessiveRequests";
                    a.severity = "HIGH";
                    a.description = "IP " + ip + " made " + to_string(count) + 
                                   " requests within " + to_string(config.timeWindowSeconds) + " seconds";
                    a.timestamp = Utils::currentTimestamp();
                    a.sourceIP = ip;
                    alerts.push_back(a);
                    break;
                }
            }
        }
        return alerts;
    }
    
    vector<Alert> detectFailedLogins(const vector<NetworkLog>& logs) {
        vector<Alert> alerts;
        unordered_map<string, vector<time_t> > failedLogins;
        
        for (size_t i = 0; i < logs.size(); ++i) {
            if (!logs[i].isValid) continue;
            if (logs[i].eventType == "LOGIN" && Utils::isErrorStatus(logs[i].statusCode)) {
                failedLogins[logs[i].sourceIP].push_back(logs[i].parsedTime);
            }
        }
        
        for (unordered_map<string, vector<time_t> >::const_iterator it = failedLogins.begin(); it != failedLogins.end(); ++it) {
            const string& ip = it->first;
            const vector<time_t>& times = it->second;
            if (times.size() < config.failedLoginThreshold) continue;
            
            for (size_t i = 0; i < times.size(); ++i) {
                size_t count = 0;
                size_t j = i;
                while (j < times.size() && difftime(times[j], times[i]) <= (double)config.timeWindowSeconds) {
                    count++;
                    j++;
                }
                if (count >= config.failedLoginThreshold) {
                    Alert a;
                    a.alertID = Utils::generateID("ALERT");
                    a.alertType = "FailedLogin";
                    a.severity = "CRITICAL";
                    a.description = "IP " + ip + " had " + to_string(count) + 
                                   " failed login attempts within " + to_string(config.timeWindowSeconds) + " seconds";
                    a.timestamp = Utils::currentTimestamp();
                    a.sourceIP = ip;
                    alerts.push_back(a);
                    break;
                }
            }
        }
        return alerts;
    }
    
    vector<Alert> detectBlockedIPs(const vector<NetworkLog>& logs) {
        vector<Alert> alerts;
        unordered_set<string> alertedIPs;
        
        for (size_t i = 0; i < logs.size(); ++i) {
            if (!logs[i].isValid) continue;
            if (config.blockedIPs.count(logs[i].sourceIP) && !alertedIPs.count(logs[i].sourceIP)) {
                Alert a;
                a.alertID = Utils::generateID("ALERT");
                a.alertType = "BlockedIP";
                a.severity = "CRITICAL";
                a.description = "Access attempt from blocked IP: " + logs[i].sourceIP;
                a.timestamp = Utils::currentTimestamp();
                a.sourceIP = logs[i].sourceIP;
                alerts.push_back(a);
                alertedIPs.insert(logs[i].sourceIP);
            }
        }
        return alerts;
    }
    
    vector<Alert> detectTrafficSpikes(const vector<NetworkLog>& logs) {
        vector<Alert> alerts;
        if (logs.empty()) return alerts;
        
        map<time_t, size_t> timeBuckets;
        for (size_t i = 0; i < logs.size(); ++i) {
            if (!logs[i].isValid) continue;
            time_t bucket = (logs[i].parsedTime / 60) * 60;
            timeBuckets[bucket]++;
        }
        
        for (map<time_t, size_t>::const_iterator it = timeBuckets.begin(); it != timeBuckets.end(); ++it) {
            time_t bucket = it->first;
            size_t count = it->second;
            if (count >= config.trafficSpikeThreshold) {
                Alert a;
                a.alertID = Utils::generateID("ALERT");
                a.alertType = "TrafficSpike";
                a.severity = "MEDIUM";
                tm* tms = localtime(&bucket);
                char buf[64];
                strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M", tms);
                a.description = string("Traffic spike detected at ") + buf + 
                               " with " + to_string(count) + " requests";
                a.timestamp = Utils::currentTimestamp();
                alerts.push_back(a);
            }
        }
        return alerts;
    }
    
    vector<Alert> detectCustomRules(const vector<NetworkLog>& logs) {
        vector<Alert> alerts;
        if (config.customRules.empty()) return alerts;
        
        for (size_t i = 0; i < logs.size(); ++i) {
            if (!logs[i].isValid) continue;
            for (size_t r = 0; r < config.customRules.size(); ++r) {
                const string& rule = config.customRules[r];
                if (logs[i].message.find(rule) != string::npos || 
                    logs[i].eventType.find(rule) != string::npos) {
                    Alert a;
                    a.alertID = Utils::generateID("ALERT");
                    a.alertType = "CustomRule";
                    a.severity = "MEDIUM";
                    a.description = "Custom rule triggered: '" + rule + "' in log from " + logs[i].sourceIP;
                    a.timestamp = Utils::currentTimestamp();
                    a.sourceIP = logs[i].sourceIP;
                    alerts.push_back(a);
                    break;
                }
            }
        }
        return alerts;
    }
};

// ============================================================================
// 7. SEARCH & FILTER ENGINE
// ============================================================================

class SearchEngine {
public:
    vector<NetworkLog> searchByIP(const vector<NetworkLog>& logs, const string& ipPattern) {
        vector<NetworkLog> results;
        for (size_t i = 0; i < logs.size(); ++i) {
            if (Utils::ipMatches(logs[i].sourceIP, ipPattern) || Utils::ipMatches(logs[i].destIP, ipPattern)) {
                results.push_back(logs[i]);
            }
        }
        return results;
    }
    
    vector<NetworkLog> searchByTimeRange(const vector<NetworkLog>& logs, 
                                               const string& start, 
                                               const string& end) {
        time_t startT = Utils::parseTimestamp(start);
        time_t endT = Utils::parseTimestamp(end);
        vector<NetworkLog> results;
        
        for (size_t i = 0; i < logs.size(); ++i) {
            if (logs[i].parsedTime >= startT && logs[i].parsedTime <= endT) {
                results.push_back(logs[i]);
            }
        }
        return results;
    }
    
    vector<NetworkLog> searchByEventType(const vector<NetworkLog>& logs, const string& type) {
        vector<NetworkLog> results;
        for (size_t i = 0; i < logs.size(); ++i) {
            if (logs[i].eventType == type) results.push_back(logs[i]);
        }
        return results;
    }
    
    vector<NetworkLog> filterSuspicious(const vector<NetworkLog>& logs, Config& config) {
        vector<NetworkLog> results;
        for (size_t i = 0; i < logs.size(); ++i) {
            if (config.blockedIPs.count(logs[i].sourceIP) || 
                (logs[i].eventType == "LOGIN" && Utils::isErrorStatus(logs[i].statusCode))) {
                results.push_back(logs[i]);
            }
        }
        return results;
    }
    
    vector<NetworkLog> filterErrors(const vector<NetworkLog>& logs) {
        vector<NetworkLog> results;
        for (size_t i = 0; i < logs.size(); ++i) {
            if (Utils::isErrorStatus(logs[i].statusCode)) results.push_back(logs[i]);
        }
        return results;
    }
};

// ============================================================================
// 8. REPORT GENERATOR
// ============================================================================

class ReportGenerator {
public:
    void exportCSV(const vector<NetworkLog>& logs, const string& filename) {
        ofstream file(filename.c_str());
        if (!file.is_open()) throw runtime_error("Cannot write CSV: " + filename);
        
        file << "Timestamp,SourceIP,DestIP,EventType,StatusCode,Message\n";
        for (size_t i = 0; i < logs.size(); ++i) {
            file << logs[i].timestamp << "," 
                 << logs[i].sourceIP << "," 
                 << logs[i].destIP << "," 
                 << logs[i].eventType << "," 
                 << logs[i].statusCode << "," 
                 << "\"" << logs[i].message << "\"\n";
        }
    }
    
    void exportAlertsCSV(const vector<Alert>& alerts, const string& filename) {
        ofstream file(filename.c_str());
        if (!file.is_open()) throw runtime_error("Cannot write alerts CSV: " + filename);
        
        file << "AlertID,AlertType,Severity,Description,Timestamp,SourceIP\n";
        for (size_t i = 0; i < alerts.size(); ++i) {
            file << alerts[i].alertID << "," 
                 << alerts[i].alertType << "," 
                 << alerts[i].severity << "," 
                 << "\"" << alerts[i].description << "\"," 
                 << alerts[i].timestamp << "," 
                 << alerts[i].sourceIP << "\n";
        }
    }
    
    void generateFullReport(const AnalysisStats& stats, 
                            const vector<Alert>& alerts,
                            const string& filename) {
        ofstream file(filename.c_str());
        if (!file.is_open()) throw runtime_error("Cannot write report: " + filename);
        
        file << "============================================================\n";
        file << "         NETWORK MONITORING & LOG ANALYSIS REPORT           \n";
        file << "============================================================\n";
        file << "Generated: " << Utils::currentTimestamp() << "\n\n";
        
        file << "EXECUTIVE SUMMARY\n";
        file << "-----------------\n";
        file << "Total Requests Processed: " << stats.totalRequests << "\n";
        file << "Unique Source IPs:        " << stats.uniqueIPs << "\n";
        file << "Error Records Found:      " << stats.errorCount << "\n";
        file << "Security Alerts Generated: " << alerts.size() << "\n\n";
        
        file << "TOP ACTIVE SOURCES\n";
        file << "------------------\n";
        for (size_t i = 0; i < stats.topActiveIPs.size(); ++i) {
            file << setw(20) << stats.topActiveIPs[i].first 
                 << " : " << stats.topActiveIPs[i].second << " requests\n";
        }
        file << "\n";
        
        file << "SECURITY FINDINGS\n";
        file << "-----------------\n";
        for (size_t i = 0; i < alerts.size(); ++i) {
            file << "[" << alerts[i].severity << "] " << alerts[i].alertType 
                 << " | " << alerts[i].description << "\n";
        }
        file << "\n";
        
        file << "RECOMMENDATIONS\n";
        file << "---------------\n";
        if (!alerts.empty()) {
            file << "1. Review all CRITICAL and HIGH severity alerts immediately.\n";
            file << "2. Consider blocking or rate-limiting flagged IP addresses.\n";
            file << "3. Investigate repeated failed login attempts for brute-force patterns.\n";
            file << "4. Monitor peak activity periods for capacity planning.\n";
        } else {
            file << "No immediate threats detected. Maintain regular monitoring.\n";
        }
        file << "\n";
        file << "============================================================\n";
        file << "                      END OF REPORT                         \n";
        file << "============================================================\n";
    }
};

// ============================================================================
// 9. SAMPLE DATA GENERATOR
// ============================================================================

class SampleDataGenerator {
public:
    static void generate(const string& filename, size_t count) {
        ofstream file(filename.c_str());
        if (!file.is_open()) throw runtime_error("Cannot create sample data");
        
        vector<string> ips;
        ips.push_back("192.168.1.10");
        ips.push_back("192.168.1.11");
        ips.push_back("192.168.1.12");
        ips.push_back("10.0.0.5");
        ips.push_back("10.0.0.6");
        ips.push_back("172.16.0.20");
        ips.push_back("172.16.0.21");
        ips.push_back("192.168.255.255");
        ips.push_back("10.0.0.99");
        ips.push_back("203.0.113.50");
        
        vector<string> events;
        events.push_back("LOGIN");
        events.push_back("LOGOUT");
        events.push_back("ACCESS");
        events.push_back("DOWNLOAD");
        events.push_back("UPLOAD");
        
        vector<string> messages;
        messages.push_back("User authenticated successfully");
        messages.push_back("Session expired");
        messages.push_back("Resource accessed");
        messages.push_back("File downloaded");
        messages.push_back("File uploaded");
        messages.push_back("Invalid credentials");
        messages.push_back("Permission denied");
        messages.push_back("Connection timeout");
        messages.push_back("Malformed request");
        
        time_t now = time(NULL);
        
        for (size_t i = 0; i < count; ++i) {
            time_t t = now - (i * 3);
            tm* tms = localtime(&t);
            
            char ts[64];
            strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", tms);
            
            string ip = ips[i % ips.size()];
            string evt = events[i % events.size()];
            int status = (i % 7 == 0) ? 401 : (i % 11 == 0) ? 500 : 200;
            string msg = messages[i % messages.size()];
            
            if (i > 100 && i < 120) { ip = "192.168.1.10"; evt = "LOGIN"; status = 401; }
            if (i > 200 && i < 250) { ip = "192.168.1.10"; }
            if (i == 300) { ip = "192.168.255.255"; }
            
            file << ts << "," << ip << ",10.0.0.1," << evt << "," << status << "," << msg << "\n";
        }
    }
};

// ============================================================================
// 10. CLI DASHBOARD
// ============================================================================

class Dashboard {
    vector<NetworkLog> logs;
    vector<Alert> alerts;
    AnalysisStats stats;
    Config config;
    LogParser parser;
    Analyzer analyzer;
    ThreatDetector detector;
    SearchEngine search;
    ReportGenerator reporter;
    bool dataLoaded;
    
public:
    Dashboard() : detector(config), dataLoaded(false) {}
    
    void run() {
        printBanner();
        int choice = 0;
        do {
            printMenu();
            cout << "\nEnter choice: ";
            if (!(cin >> choice)) {
                cin.clear();
                cin.ignore(10000, '\n');
                choice = 0;
            }
            cin.ignore(10000, '\n');
            
            switch (choice) {
                case 1: loadLogFile(); break;
                case 2: generateSampleData(); break;
                case 3: viewStatistics(); break;
                case 4: viewAlerts(); break;
                case 5: searchRecords(); break;
                case 6: filterRecords(); break;
                case 7: exportReports(); break;
                case 8: loadConfig(); break;
                case 0: cout << "Exiting...\n"; break;
                default: cout << "Invalid choice.\n";
            }
            if (choice != 0) {
                cout << "\nPress Enter to continue...";
                cin.get();
            }
        } while (choice != 0);
    }
    
private:
    void printBanner() {
        cout << "\n";
        cout << "===============================================================\n";
        cout << "     NETWORK MONITORING & LOG ANALYSIS SYSTEM (CPP-2)        \n";
        cout << "          High-Performance C++ Log Processing Engine         \n";
        cout << "===============================================================\n";
        cout << "\n";
    }
    
    void printMenu() {
        cout << "\n------------------------ MAIN MENU ---------------------------\n";
        cout << " 1. Load Log File\n";
        cout << " 2. Generate Sample Dataset\n";
        cout << " 3. View Statistics\n";
        cout << " 4. View Security Alerts\n";
        cout << " 5. Search Records\n";
        cout << " 6. Filter Records\n";
        cout << " 7. Export Reports\n";
        cout << " 8. Load Configuration\n";
        cout << " 0. Exit\n";
        cout << "--------------------------------------------------------------\n";
    }
    
    void loadLogFile() {
        cout << "Enter log file path: ";
        string path;
        getline(cin, path);
        if (path.empty()) path = "sample_logs.csv";
        
        try {
            cout << "Parsing log file (multi-threaded)...\n";
            size_t errors = 0;
            chrono::high_resolution_clock::time_point start = chrono::high_resolution_clock::now();
            
            logs = parser.parseFile(path, errors);
            
            chrono::high_resolution_clock::time_point end = chrono::high_resolution_clock::now();
            long long duration = chrono::duration_cast<chrono::milliseconds>(end - start).count();
            
            stats = analyzer.analyze(logs);
            alerts = detector.detect(logs);
            dataLoaded = true;
            
            cout << "\nLoaded " << logs.size() << " records in " << duration << "ms\n";
            cout << "  Valid: " << (logs.size() - errors) << " | Invalid: " << errors << "\n";
            cout << "  Alerts generated: " << alerts.size() << "\n";
        } catch (const exception& e) {
            cerr << "Error: " << e.what() << "\n";
        }
    }
    
    void generateSampleData() {
        cout << "Enter output filename [sample_logs.csv]: ";
        string fname;
        getline(cin, fname);
        if (fname.empty()) fname = "sample_logs.csv";
        
        cout << "Enter record count [5000]: ";
        size_t count = 5000;
        cin >> count;
        cin.ignore(10000, '\n');
        
        try {
            SampleDataGenerator::generate(fname, count);
            cout << "Generated " << count << " sample records in " << fname << "\n";
            cout << "  Tip: Use option 1 to load this file.\n";
        } catch (const exception& e) {
            cerr << "Error: " << e.what() << "\n";
        }
    }
    
    void viewStatistics() {
        if (!dataLoaded) {
            cout << "No data loaded. Please load a log file first (Option 1).\n";
            return;
        }
        analyzer.printStats(stats);
    }
    
    void viewAlerts() {
        if (!dataLoaded) {
            cout << "No data loaded. Please load a log file first (Option 1).\n";
            return;
        }
        cout << "\n+--------------------------------------------------------------+\n";
        cout << "|                    SECURITY ALERTS                             |\n";
        cout << "+--------------------------------------------------------------+\n";
        if (alerts.empty()) {
            cout << "| No threats detected.                                         |\n";
        } else {
            for (size_t i = 0; i < alerts.size(); ++i) {
                cout << "| [" << setw(8) << alerts[i].severity << "] " 
                          << setw(20) << alerts[i].alertType << " |\n";
                cout << "|   " << setw(58) << alerts[i].description << "|\n";
                cout << "|   IP: " << setw(52) << alerts[i].sourceIP << "|\n";
                cout << "+--------------------------------------------------------------+\n";
            }
        }
        cout << "+--------------------------------------------------------------+\n";
    }
    
    void searchRecords() {
        if (!dataLoaded) {
            cout << "No data loaded.\n";
            return;
        }
        cout << "\nSearch by:\n";
        cout << "1. IP Address\n";
        cout << "2. Date/Time Range\n";
        cout << "3. Event Type\n";
        cout << "Choice: ";
        int c; cin >> c; cin.ignore(10000, '\n');
        
        vector<NetworkLog> results;
        if (c == 1) {
            cout << "Enter IP (or pattern like 192.168.1.*): ";
            string ip; getline(cin, ip);
            results = search.searchByIP(logs, ip);
        } else if (c == 2) {
            cout << "Enter start time (YYYY-MM-DD HH:MM:SS): ";
            string start; getline(cin, start);
            cout << "Enter end time (YYYY-MM-DD HH:MM:SS): ";
            string end; getline(cin, end);
            results = search.searchByTimeRange(logs, start, end);
        } else if (c == 3) {
            cout << "Enter event type (LOGIN, ACCESS, etc.): ";
            string type; getline(cin, type);
            results = search.searchByEventType(logs, type);
        }
        
        cout << "\nFound " << results.size() << " records:\n";
        cout << "--------------------------------------------------------------\n";
        size_t limit = results.size() < 20 ? results.size() : 20;
        for (size_t i = 0; i < limit; ++i) {
            cout << results[i].timestamp << " | " << results[i].sourceIP << " | " 
                      << results[i].eventType << " | " << results[i].statusCode << " | " << results[i].message << "\n";
        }
        if (results.size() > 20) cout << "... and " << (results.size() - 20) << " more.\n";
    }
    
    void filterRecords() {
        if (!dataLoaded) {
            cout << "No data loaded.\n";
            return;
        }
        cout << "\nFilter:\n";
        cout << "1. Suspicious Activities\n";
        cout << "2. Error Records\n";
        cout << "Choice: ";
        int c; cin >> c; cin.ignore(10000, '\n');
        
        vector<NetworkLog> results;
        if (c == 1) results = search.filterSuspicious(logs, config);
        else if (c == 2) results = search.filterErrors(logs);
        
        cout << "\nFound " << results.size() << " records:\n";
        for (size_t i = 0; i < results.size(); ++i) {
            cout << results[i].timestamp << " | " << results[i].sourceIP << " | " 
                      << results[i].eventType << " | " << results[i].statusCode << "\n";
        }
    }
    
    void exportReports() {
        if (!dataLoaded) {
            cout << "No data loaded.\n";
            return;
        }
        cout << "\nExport Options:\n";
        cout << "1. Full Text Report\n";
        cout << "2. Logs to CSV\n";
        cout << "3. Alerts to CSV\n";
        cout << "Choice: ";
        int c; cin >> c; cin.ignore(10000, '\n');
        
        try {
            if (c == 1) {
                reporter.generateFullReport(stats, alerts, "report.txt");
                cout << "Report exported to report.txt\n";
            } else if (c == 2) {
                reporter.exportCSV(logs, "logs_export.csv");
                cout << "Logs exported to logs_export.csv\n";
            } else if (c == 3) {
                reporter.exportAlertsCSV(alerts, "alerts_export.csv");
                cout << "Alerts exported to alerts_export.csv\n";
            }
        } catch (const exception& e) {
            cerr << "Export failed: " << e.what() << "\n";
        }
    }
    
    void loadConfig() {
        cout << "Enter config file path [config.ini]: ";
        string path;
        getline(cin, path);
        if (path.empty()) path = "config.ini";
        
        if (config.loadFromFile(path)) {
            cout << "Configuration loaded successfully.\n";
            cout << "  Max requests/IP: " << config.maxRequestsPerIP << "\n";
            cout << "  Failed login threshold: " << config.failedLoginThreshold << "\n";
            cout << "  Blocked IPs: " << config.blockedIPs.size() << "\n";
        } else {
            cout << "Could not load file. Using default configuration.\n";
        }
    }
};

// ============================================================================
// 11. MAIN ENTRY POINT
// ============================================================================

int main(int argc, char* argv[]) {
    try {
        if (argc > 1) {
            string cmd = argv[1];
            if (cmd == "--generate") {
                string fname = (argc > 2) ? argv[2] : "sample_logs.csv";
                size_t count = (argc > 3) ? stoul(argv[3]) : 5000;
                SampleDataGenerator::generate(fname, count);
                cout << "Generated " << count << " records to " << fname << "\n";
                return 0;
            }
            if (cmd == "--analyze") {
                string fname = (argc > 2) ? argv[2] : "sample_logs.csv";
                Config cfg;
                LogParser parser;
                Analyzer analyzer;
                ThreatDetector detector(cfg);
                ReportGenerator reporter;
                
                size_t errors = 0;
                vector<NetworkLog> logs = parser.parseFile(fname, errors);
                AnalysisStats stats = analyzer.analyze(logs);
                vector<Alert> alerts = detector.detect(logs);
                
                reporter.generateFullReport(stats, alerts, "report.txt");
                reporter.exportCSV(logs, "logs_export.csv");
                reporter.exportAlertsCSV(alerts, "alerts_export.csv");
                
                cout << "Analysis complete.\n";
                cout << "  Records: " << logs.size() << " | Alerts: " << alerts.size() << "\n";
                cout << "  Output: report.txt, logs_export.csv, alerts_export.csv\n";
                return 0;
            }
        }
        
        Dashboard dashboard;
        dashboard.run();
        
    } catch (const exception& e) {
        cerr << "Fatal error: " << e.what() << "\n";
        return 1;
    }
    
    return 0;
}
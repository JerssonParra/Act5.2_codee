/*
 * Reads a server access log and uses hash tables to count the attempts,
 * the different IPs and the attempts per hour of every server. Prints a
 * table of servers and the hourly attempts of the possible attack target
 * and the possible botnet command center.
 * Author(s): A01832672,A01648001,A01779117
 * Date: 2026-11-26
 */

#include <algorithm>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

using namespace std;

const int HOURS_PER_DAY = 24;
const int SERVER_COLUMN_WIDTH = 34;
const int ATTEMPTS_COLUMN_WIDTH = 12;
const int WIDE_COLUMN_WIDTH = 16;
const int TABLE_WIDTH = 78;
const int HOUR_DIGITS = 2;
const string LOG_FILE_NAME = "bitacora.txt";

struct ServerInfo {
	int attempts = 0;
	unordered_map<string, int> ipAttempts;
	int attemptsPerHour[HOURS_PER_DAY] = {0};
};

// Registers one access attempt in the data of a server.
// servers: hash table with the data of every server, by server name.
// serverName: name of the server that received the attempt.
// ip: source IP of the attempt, without the port.
// hour: hour of the day (0 to 23) of the attempt.
// Return value: none.
// Complexity: O(1) average.
void addAttempt(unordered_map<string, ServerInfo>& servers,
		const string& serverName,
		const string& ip,
		int hour) {
	ServerInfo& info = servers[serverName];
	info.attempts++;
	info.ipAttempts[ip]++;
	info.attemptsPerHour[hour]++;
}

// Extracts the data of one log line and registers its attempt.
// line: log line with month, day, time, IP with port and server.
// servers: hash table where the attempt is stored.
// Return value: none.
// Complexity: O(1) average, the length of a line is bounded.
void parseLine(const string& line,
		unordered_map<string, ServerInfo>& servers) {
	stringstream lineStream(line);
	string month = "";
	string day = "";
	string time = "";
	string ipWithPort = "";
	string serverName = "";
	lineStream >> month >> day >> time >> ipWithPort >> serverName;
	if (time.size() >= HOUR_DIGITS && !serverName.empty()) {
		string ip = ipWithPort.substr(0, ipWithPort.find(':'));
		int hour = stoi(time.substr(0, HOUR_DIGITS));
		addAttempt(servers, serverName, ip, hour);
	}
}

// Reads the log file line by line and stores every attempt.
// fileName: path of the log file.
// servers: hash table where the data is stored.
// Return value: true if the file was opened, false otherwise.
// Complexity: O(N) average, N is the number of records.
bool loadFile(const string& fileName,
		unordered_map<string, ServerInfo>& servers) {
	ifstream file(fileName);
	bool isOpen = file.is_open();
	string line = "";
	while (isOpen && getline(file, line)) {
		if (!line.empty()) {
			parseLine(line, servers);
		}
	}
	return isOpen;
}

// Sorts the server names from most to fewest attempts, ties by name.
// servers: hash table with the data of every server.
// Return value: vector with the server names in order.
// Complexity: O(S log S), S is the number of servers.
vector<string> getOrderedServers(
		const unordered_map<string, ServerInfo>& servers) {
	vector<string> orderedServers = {};
	for (const auto& server : servers) {
		orderedServers.push_back(server.first);
	}
	sort(orderedServers.begin(), orderedServers.end(),
			[&servers](const string& first, const string& second) {
				int firstAttempts = servers.at(first).attempts;
				int secondAttempts = servers.at(second).attempts;
				if (firstAttempts != secondAttempts) {
					return firstAttempts > secondAttempts;
				}
				return first < second;
			});
	return orderedServers;
}

// Prints the table with attempts, different IPs and average per IP.
// servers: hash table with the data of every server.
// orderedServers: server names in the order to print.
// Return value: none.
// Complexity: O(S), S is the number of servers.
void printServerTable(const unordered_map<string, ServerInfo>& servers,
		const vector<string>& orderedServers) {
	cout << left << setw(SERVER_COLUMN_WIDTH) << "Server"
			<< right << setw(ATTEMPTS_COLUMN_WIDTH) << "Attempts"
			<< setw(WIDE_COLUMN_WIDTH) << "Different IPs"
			<< setw(WIDE_COLUMN_WIDTH) << "Average/IP" << '\n';
	cout << string(TABLE_WIDTH, '-') << '\n';
	for (const string& serverName : orderedServers) {
		const ServerInfo& info = servers.at(serverName);
		int differentIps = info.ipAttempts.size();
		double average = 0.0;
		if (differentIps > 0) {
			average = static_cast<double>(info.attempts) / differentIps;
		}
		cout << left << setw(SERVER_COLUMN_WIDTH) << serverName
				<< right << setw(ATTEMPTS_COLUMN_WIDTH) << info.attempts
				<< setw(WIDE_COLUMN_WIDTH) << differentIps
				<< setw(WIDE_COLUMN_WIDTH) << fixed << setprecision(1)
				<< average << '\n';
	}
}

// Finds the server with the most attempts, ties broken by name.
// servers: hash table with the data of every server.
// Return value: name of the server with the most attempts.
// Complexity: O(S), S is the number of servers.
string findAttackTarget(const unordered_map<string, ServerInfo>& servers) {
	string target = "";
	int largestAttempts = -1;
	for (const auto& server : servers) {
		int attempts = server.second.attempts;
		if (attempts > largestAttempts ||
				(attempts == largestAttempts && server.first < target)) {
			largestAttempts = attempts;
			target = server.first;
		}
	}
	return target;
}

// Finds the server reached by the most different IPs, ties by name.
// servers: hash table with the data of every server.
// Return value: name of the server with the most different IPs.
// Complexity: O(S), S is the number of servers.
string findCommandCenter(const unordered_map<string, ServerInfo>& servers) {
	string commandCenter = "";
	int largestIpCount = -1;
	for (const auto& server : servers) {
		int ipCount = server.second.ipAttempts.size();
		if (ipCount > largestIpCount ||
				(ipCount == largestIpCount && server.first < commandCenter)) {
			largestIpCount = ipCount;
			commandCenter = server.first;
		}
	}
	return commandCenter;
}

// Prints the attempts per hour of the servers to review.
// servers: hash table with the data of every server.
// suspiciousServers: names of the servers to print, without repeats.
// Return value: none.
// Complexity: O(K), K is the number of suspicious servers.
void printHourlyAttempts(const unordered_map<string, ServerInfo>& servers,
		const vector<string>& suspiciousServers) {
	for (const string& serverName : suspiciousServers) {
		const ServerInfo& info = servers.at(serverName);
		cout << "\nAttempts per hour - " << serverName << '\n';
		for (int hour = 0; hour < HOURS_PER_DAY; hour++) {
			cout << setw(HOUR_DIGITS) << setfill('0') << hour << ":00  "
					<< setfill(' ') << info.attemptsPerHour[hour] << '\n';
		}
	}
}

// Runs the program and shows the results.
// Parameters: none.
// Return value: 0 if everything works, 1 if the file cannot be opened.
// Complexity: O(N + S log S), N records and S servers.
int main() {
	unordered_map<string, ServerInfo> servers = {};
	int exitCode = 0;
	if (loadFile(LOG_FILE_NAME, servers)) {
		vector<string> orderedServers = getOrderedServers(servers);
		cout << "SERVER TABLE\n";
		printServerTable(servers, orderedServers);

		string attackTarget = findAttackTarget(servers);
		string commandCenter = findCommandCenter(servers);
		vector<string> suspiciousServers = {attackTarget};
		if (commandCenter != attackTarget) {
			suspiciousServers.push_back(commandCenter);
		}
		cout << "\nPossible main attack target: " << attackTarget << '\n';
		cout << "Possible botnet command center: " << commandCenter << '\n';
		printHourlyAttempts(servers, suspiciousServers);
	} else {
		cout << "Could not open " << LOG_FILE_NAME << '\n';
		exitCode = 1;
	}
	return exitCode;
}

#include <algorithm>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using namespace std;

struct ServerInfo {
    int attempts = 0;
    unordered_map<string, int> ipAttempts;
    int attemptsPerHour[24] = {0};
};
// agrega un intento al servidor
// Parameters: servers guarda los servidores, serverName es el servidor ip es la IP de origen y hour es la hora del intento
// return value: none
// complexity: O(1) average

void addAttempt(unordered_map<string, ServerInfo>& servers,
                const string& serverName,
                const string& ip,
                int hour) {
    servers[serverName].attempts++;
    servers[serverName].ipAttempts[ip]++;
    servers[serverName].attemptsPerHour[hour]++;
}

// lee la bitacora linea por linea y guarda los datos necesarios
//parameters fileName es el archivo y servers guarda la informacion
// return value: true si se pudo abrir el archivo false si no
//complexity: O(N) average dond n es el numero de registros

bool loadFile(const string& fileName,
              unordered_map<string, ServerInfo>& servers) {
    ifstream file(fileName);
    if (!file.is_open()) {
        return false;
    }
    string line = "";
    while (getline(file, line)) {
        if (line != "") {
            stringstream ss(line);
            string month = "";
            int day = 0;
            string time = "";
            string ipWithPort = "";
            string serverName = "";
            ss >> month >> day >> time >> ipWithPort >> serverName;
            size_t colonPosition = ipWithPort.find(':');
            string ip = ipWithPort.substr(0, colonPosition);
            int hour = stoi(time.substr(0, 2));
            addAttempt(servers, serverName, ip, hour);
        }
    }

    file.close();
    return true;
}

// Ordena los servidores del que tiene mas intentos al que tiene menos
// parameters - servers contiene la informacion de todos los servidores
// return value vector con los nombres de los servidores ya ordenados
// Complexity: O(S logS) donde s es el numero de servidores

vector<string> getOrderedServers(
    const unordered_map<string, ServerInfo>& servers) {
    vector<string> orderedServers;
    for (const auto& server : servers) {
        orderedServers.push_back(server.first);
    }
    sort(orderedServers.begin(), orderedServers.end(),
         [&servers](const string& first, const string& second) {
             if (servers.at(first).attempts != servers.at(second).attempts) {
                 return servers.at(first).attempts > servers.at(second).attempts;
             }
             return first < second;
         });
    return orderedServers;
}

// imprme la tabla con intentos, IP diferentes y promedio por servidor
// parameters - servers contiene los datos y orderedServers indica el orden
// return value none
//complexuty: O(s) donde S es el numero de servidores
void printServerTable(const unordered_map<string, ServerInfo>& servers,
                      const vector<string>& orderedServers) {
    cout << left << setw(34) << "Server"
         << right << setw(12) << "Attempts"
         << setw(16) << "Different IPs"
         << setw(16) << "Average/IP" << '\n';
    cout << string(78, '-') << '\n';
    for (const string& serverName : orderedServers) {
        const ServerInfo& info = servers.at(serverName);
        int differentIPs = static_cast<int>(info.ipAttempts.size());
        double average = 0.0;
        if (differentIPs > 0) {
            average = static_cast<double>(info.attempts) / differentIPs;
        }
        cout << left << setw(34) << serverName
             << right << setw(12) << info.attempts
             << setw(16) << differentIPs
             << setw(16) << fixed << setprecision(1) << average << '\n';
    }
}

// Busca el servidor que recibio mas intentos
// parameters - servers contiene la informacion de todos los servidores
// return value nombre del servidor con mas intentos
// Complexity: O(s) donde S es el numero de servidores
string findAttackTarget(const unordered_map<string, ServerInfo>& servers) {
    string target = "";
    int largestAttempts = -1;
    for (const auto& server : servers) {
        if (server.second.attempts > largestAttempts) {
            largestAttempts = server.second.attempts;
            target = server.first;
        }
    }
    return target;
}

// Busca el servidor al que llegaron mas IP diferentes
//Parameters  servers contiene la informacion de todos los servidores
// Return value nombre del servidor con mas IP diferentes
// Complexity: O(s) donde S es el numero de servidores
string findCommandCenter(const unordered_map<string, ServerInfo>& servers) {
    string commandCenter = "";
    size_t largestIPCount = 0;
    for (const auto& server : servers) {
        if (server.second.ipAttempts.size() > largestIPCount) {
            largestIPCount = server.second.ipAttempts.size();
            commandCenter = server.first;
        }
    }
    return commandCenter;
}

// Imprime los intentos por hora de los servidores sospechosos
// Parameters - servers contiene la informacion y suspiciousServers los servidores a revisar
// Return value none
// Complexity: O(k) donde K es el numero de servidores sospechosos
void printHourlyAttempts(
    const unordered_map<string, ServerInfo>& servers,
    const unordered_set<string>& suspiciousServers) {
    for (const string& serverName : suspiciousServers) {
        cout << "\nAttempts per hour - " << serverName << '\n';

        for (int hour = 0; hour < 24; hour++) {
            cout << setw(2) << setfill('0') << hour << ":00  "
                 << setfill(' ') << servers.at(serverName).attemptsPerHour[hour]
                 << '\n';
        }
    }
}

//ejecuta el programa y muestra los resultados
// parameters - none
// return value 0 si todo funciona bien y 1 si no se puede abrur el archivo
// complexity: O(n+s log s)
int main() {
    unordered_map<string, ServerInfo> servers;

    if (!loadFile("bitacora.txt", servers)) {
        cout << "Could not open bitacora.txt\n";
        return 1;
    }

    vector<string> orderedServers = getOrderedServers(servers);

    cout << "SERVER TABLE\n";
    printServerTable(servers, orderedServers);

    string attackTarget = findAttackTarget(servers);
    string commandCenter = findCommandCenter(servers);

    unordered_set<string> suspiciousServers;
    suspiciousServers.insert(attackTarget);
    suspiciousServers.insert(commandCenter);

    cout << "\nPossible main attack target: " << attackTarget << '\n';
    cout << "Possible botnet command center: " << commandCenter << '\n';

    printHourlyAttempts(servers, suspiciousServers);

    return 0;
}
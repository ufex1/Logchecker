/* Мини программа для анализа файлов с логами в формате:
"Jul 20 10:23:01 server sshd[1234]: Failed password for invalid user admin from 192.168.1.5 port 51234 ssh2".
Программа выводит сообщение со списком адресов, которые заподозрены в брудфорсе.
Кроме того, выводится статистика, которая содержит: количество строк в файле, количество успешно распознанных строк,
нераспознанных строк, количество удачных и неудачных попыток входа, количество уникальных ip и предупреждений.
*/
#include <iostream>
#include <string>
#include <map>
#include <fstream> // для работы с файлами
#include <deque>

long parse_timestamp(const std::string& line) {
    try {
        int day = std::stoi(line.substr(4, 2));
        int h  = std::stoi(line.substr(7, 2));
        int m  = std::stoi(line.substr(10, 2));
        int s  = std::stoi(line.substr(13, 2));
        // считаем секунды от начала месяца
        return day * 86400L + h * 3600 + m * 60 + s;
    }
    catch (...) { // перехват любой ситуации
        return 0;
    }
}

bool parse_line(const std::string& line, std::string& ip, bool& is_failed) {
    if (line.find("Failed")!= std::string::npos) { // ищем удачная или неудачная попытка входа
        is_failed = true;
    }
    else if (line.find("Accepted") != std::string::npos) {
        is_failed = false;
    }
    else {
        return false; // если нет ни Failed ни Accepted
    }

    size_t from_pos = line.find("from"); // ищем from
    if (from_pos == std::string::npos) {
        return false; // проверка нашлось ли from вообще
    }

    size_t ip_start = from_pos + 5; // чтобы читать только ip после from
    if (ip_start >= line.length()) return false; // исключаем выход за пределы строки

    size_t ip_end = line.find(' ', ip_start); // ищем пробел начиная с позиции ip_start
    if (ip_end == std::string::npos) {
        return false; //проверка есть ли пробелы после ip
    }

    ip = line.substr(ip_start, ip_end - ip_start);
    return true;
}

// параметр window_seconds — без него не с чем сравнивать устарела метка или нет
void anal_log(const std::string& filename, size_t pipec, long window_seconds) {
    std::ifstream file(filename);

    size_t lines_total = 0;
    size_t alerts_total = 0;
    size_t good = 0;
    size_t bad = 0;
    size_t no = 0;
    size_t parsed_lines = 0;

    if (!file.is_open()) {
        std::cout << "Не удалось открыть файл\n";
        return;
    }

    std::map<std::string, std::deque<long>> attempt_counts; // создаем map для сохранения туда ip и времён неудачных попыток входа
    std::string line;

    while (std::getline(file, line)) {
        std::string ip;
        bool is_failed;
        lines_total++;

        if (!parse_line(line, ip, is_failed)) {
            no++; // увеличиваем счетчик ДО continue, иначе строка ниже никогда не выполнится
            continue; // если функция parse_line вернула false, то скип
        }
        parsed_lines++;
        long current_time = parse_timestamp(line);

        if (is_failed) {
            bad++; // считаем неудачную попытку
            auto& times = attempt_counts[ip]; // ссылка на deque именно этого IP
            times.push_back(current_time);   // добавляем текущий момент неудачи в конец
            while (!times.empty() && current_time - times.front() > window_seconds) {
                times.pop_front();
            }
            if (times.size() == pipec) { // сравнение со значением, при котором стоит выдать предупреждение о брудфорсе
                std::cout << "ALERT: Подозрение на брутфорс с IP " << ip
                          << " (" << times.size() << " неудач за последние "
                          << window_seconds << " секунд)\n";
                alerts_total++;
            }
        }
        else {
            attempt_counts[ip].clear(); // сброс, чтобы при повторном входе не учитывать прошлые неудачные попытки входа
            good++;
        }
    }

    std::cout << "\nСтатистика\n";
    std::cout << "Всего строк в файле: " << lines_total << "\n";
    std::cout << "Успешно распознано: " << parsed_lines << "\n";
    std::cout << "Не распознано: " << no << "\n";
    std::cout << "Неудачных попыток: " << bad << "\n";
    std::cout << "Успешных входов: " << good << "\n";
    std::cout << "Уникальных IP: " << attempt_counts.size() << "\n";
    std::cout << "Сработало ALERT: " << alerts_total << "\n";
}

int main() {
    size_t pipec = 3; // выбранное значение для предупреждения о попытке брудфорса
    long window_seconds = 60; // окно в 60 секунд — можно менять и смотреть, как влияет на результат
    anal_log("путь к файлу", pipec, window_seconds);
    return 0;
}
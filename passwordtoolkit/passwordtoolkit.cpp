// PasswordToolkit.cpp
// A menu-driven cybersecurity toolkit:
//   1. Password strength checker    2. Random password generator
//   3. Caesar cipher                4. Caesar brute-force cracker

#include <iostream>
#include <string>
#include <vector>
#include <cctype>
#include <cstdlib>
#include <ctime>
#include <limits>
using namespace std;

// Holds the result of checking one password.
struct PasswordReport {
    int score;             // 0 - 100
    vector<string> tips;   // suggestions for improving the password
};

// Passwords attackers try first.
const vector<string> COMMON_PASSWORDS = {
    "password", "123456", "12345678", "qwerty", "abc123",
    "letmein", "monkey", "iloveyou", "admin", "welcome"
};

// Common English words, used to spot a correct decryption.
const vector<string> COMMON_WORDS = {
    "the", "and", "is", "to", "of", "in", "it", "you", "that", "this",
    "hello", "world", "secret", "message", "attack", "dawn", "meet",
    "password", "are", "for", "with", "have", "will", "be", "my"
};

// ---------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------

// Returns true if word appears in the list.
bool inList(const string& word, const vector<string>& list) {
    for (const string& item : list) {
        if (word == item) return true;
    }
    return false;
}

// Returns a lowercase copy of the text.
string toLowerCase(string text) {
    for (size_t i = 0; i < text.size(); i++) {
        text[i] = tolower(static_cast<unsigned char>(text[i]));
    }
    return text;
}

// Reads a whole line (spaces allowed).
string readLine(const string& prompt) {
    cout << prompt;
    string line;
    getline(cin, line);
    return line;
}

// Keeps asking until the user types a whole number from low to high.
int readInt(const string& prompt, int low, int high) {
    while (true) {
        cout << prompt;
        int value;
        if (cin >> value && value >= low && value <= high) {
            cin.ignore(numeric_limits<streamsize>::max(), '\n');
            return value;
        }
        cin.clear();  // clear the error and throw away the bad input
        cin.ignore(numeric_limits<streamsize>::max(), '\n');
        cout << "Please enter a number from " << low << " to " << high << ".\n";
    }
}

void printHeader(const string& title) {
    cout << "\n----------------------------------------\n";
    cout << title << "\n";
    cout << "----------------------------------------\n";
}

// ---------------------------------------------------------------
// Feature 1: Password strength checker
// ---------------------------------------------------------------

// Builds a score out of 100 and collects tips along the way.
PasswordReport analyzePassword(const string& pw) {
    PasswordReport report;
    report.score = 0;

    // One pass through the password to find out what it contains.
    bool hasLower = false, hasUpper = false, hasDigit = false, hasSymbol = false;
    bool hasRepeat = false, hasSequence = false;
    for (size_t i = 0; i < pw.size(); i++) {
        unsigned char c = pw[i];
        if (islower(c)) hasLower = true;
        else if (isupper(c)) hasUpper = true;
        else if (isdigit(c)) hasDigit = true;
        else if (c != ' ') hasSymbol = true;

        if (i >= 2) {
            if (pw[i] == pw[i - 1] && pw[i] == pw[i - 2]) hasRepeat = true;           // aaa
            if (pw[i] == pw[i - 1] + 1 && pw[i - 1] == pw[i - 2] + 1) hasSequence = true;  // abc
        }
    }

    // Length is worth the most points.
    if (pw.size() >= 16) report.score += 40;
    else if (pw.size() >= 12) report.score += 30;
    else if (pw.size() >= 8) report.score += 20;
    else {
        report.score += 5;
        report.tips.push_back("Use at least 8 characters (12+ is better).");
    }

    // Points for each type of character.
    if (hasLower) report.score += 10;
    else report.tips.push_back("Add lowercase letters.");
    if (hasUpper) report.score += 15;
    else report.tips.push_back("Add uppercase letters.");
    if (hasDigit) report.score += 15;
    else report.tips.push_back("Add numbers.");
    if (hasSymbol) report.score += 20;
    else report.tips.push_back("Add symbols like ! @ # $ %.");

    // Penalties for common weaknesses.
    if (hasRepeat) {
        report.score -= 10;
        report.tips.push_back("Avoid repeating a character 3+ times.");
    }
    if (hasSequence) {
        report.score -= 10;
        report.tips.push_back("Avoid sequences such as abc or 123.");
    }
    if (inList(toLowerCase(pw), COMMON_PASSWORDS)) {
        report.score = 0;
        report.tips.push_back("This is a very common password. Attackers try it first!");
    }

    // Keep the score between 0 and 100.
    if (report.score < 0) report.score = 0;
    if (report.score > 100) report.score = 100;
    return report;
}

// Turns a score into a word.
string strengthLabel(int score) {
    if (score >= 80) return "Very Strong";
    if (score >= 60) return "Strong";
    if (score >= 40) return "Okay";
    if (score >= 20) return "Weak";
    return "Very Weak";
}

void runStrengthChecker() {
    printHeader("PASSWORD STRENGTH CHECKER");
    string pw = readLine("Enter a password to test: ");
    if (pw.empty()) {
        cout << "You did not type anything.\n";
        return;
    }

    PasswordReport report = analyzePassword(pw);
    cout << "\nScore: " << report.score << "/100 (" << strengthLabel(report.score) << ")\n";
    if (report.tips.empty()) {
        cout << "Great job! No suggestions.\n";
    }
    for (const string& tip : report.tips) {
        cout << "  - " << tip << "\n";
    }
}

// ---------------------------------------------------------------
// Feature 2: Random password generator
// ---------------------------------------------------------------

string generatePassword(int length, bool useSymbols) {
    const string lowers = "abcdefghijklmnopqrstuvwxyz";
    const string uppers = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const string digits = "0123456789";
    const string symbols = "!@#$%^&*()-_=+?";

    // Pool of every character we are allowed to pick from.
    string pool = lowers + uppers + digits;
    if (useSymbols) pool += symbols;

    // Guarantee one of each type first.
    string password = "";
    password += lowers[rand() % lowers.size()];
    password += uppers[rand() % uppers.size()];
    password += digits[rand() % digits.size()];
    if (useSymbols) password += symbols[rand() % symbols.size()];

    // Fill the rest with random characters.
    while (static_cast<int>(password.size()) < length) {
        password += pool[rand() % pool.size()];
    }

    // Shuffle so the guaranteed characters are not always at the front.
    for (size_t i = password.size() - 1; i > 0; i--) {
        swap(password[i], password[rand() % (i + 1)]);
    }
    return password;
}

void runGenerator() {
    printHeader("RANDOM PASSWORD GENERATOR");
    int length = readInt("Password length (6-40): ", 6, 40);
    int symbolChoice = readInt("Include symbols? (1 = yes, 2 = no): ", 1, 2);

    string pw = generatePassword(length, symbolChoice == 1);
    PasswordReport report = analyzePassword(pw);  // grade our own password
    cout << "\nGenerated password: " << pw << "\n";
    cout << "Strength: " << report.score << "/100 (" << strengthLabel(report.score) << ")\n";
}

// ---------------------------------------------------------------
// Feature 3: Caesar cipher
// ---------------------------------------------------------------

// Shifts every letter by 'shift' places. Other characters stay the same.
// A negative shift decrypts.
string caesarShift(string text, int shift) {
    shift = ((shift % 26) + 26) % 26;  // keep the shift between 0 and 25

    for (size_t i = 0; i < text.size(); i++) {
        char c = text[i];
        if (isupper(static_cast<unsigned char>(c))) {
            text[i] = 'A' + (c - 'A' + shift) % 26;
        }
        else if (islower(static_cast<unsigned char>(c))) {
            text[i] = 'a' + (c - 'a' + shift) % 26;
        }
    }
    return text;
}

void runCaesar() {
    printHeader("CAESAR CIPHER");
    int mode = readInt("1 = Encrypt, 2 = Decrypt: ", 1, 2);
    int shift = readInt("Shift amount (1-25): ", 1, 25);
    string text = readLine("Enter your message: ");

    if (mode == 1) {
        cout << "\nEncrypted: " << caesarShift(text, shift) << "\n";
    }
    else {
        cout << "\nDecrypted: " << caesarShift(text, -shift) << "\n";
    }
}

// ---------------------------------------------------------------
// Feature 4: Caesar brute-force cracker
// ---------------------------------------------------------------

// Scores how English-looking the text is:
// 10 points per known word, 1 point per common letter (e, t, a, o, i, n).
int englishScore(const string& text) {
    int score = 0;
    string word = "";

    for (size_t i = 0; i <= text.size(); i++) {
        if (i < text.size() && isalpha(static_cast<unsigned char>(text[i]))) {
            word += tolower(static_cast<unsigned char>(text[i]));
        }
        else {
            if (inList(word, COMMON_WORDS)) score += 10;
            word = "";
        }
    }

    for (char c : text) {
        if (string("etaoin").find(tolower(static_cast<unsigned char>(c))) != string::npos) {
            score++;
        }
    }
    return score;
}

void runBruteForce() {
    printHeader("CAESAR BRUTE-FORCE CRACKER");
    string cipher = readLine("Paste the encrypted message: ");
    if (cipher.empty()) {
        cout << "You did not type anything.\n";
        return;
    }

    int bestShift = 1;
    int bestScore = -1;

    cout << "\nTrying all 25 shifts:\n";
    for (int shift = 1; shift <= 25; shift++) {
        string attempt = caesarShift(cipher, -shift);
        cout << "  Shift " << shift << ": " << attempt << "\n";

        int score = englishScore(attempt);
        if (score > bestScore) {
            bestScore = score;
            bestShift = shift;
        }
    }
    cout << "\nMost likely answer: shift " << bestShift << " -> "
        << caesarShift(cipher, -bestShift) << "\n";
}

// ---------------------------------------------------------------
// Menu and main
// ---------------------------------------------------------------

int main() {
    srand(static_cast<unsigned int>(time(0)));  // different random numbers each run

    bool running = true;
    while (running) {
        cout << "\n========== PASSWORD TOOLKIT ==========\n";
        cout << "1. Check password strength\n";
        cout << "2. Generate a random password\n";
        cout << "3. Caesar cipher (encrypt/decrypt)\n";
        cout << "4. Brute-force a Caesar cipher\n";
        cout << "5. Quit\n";
        cout << "======================================\n";

        switch (readInt("Choose an option (1-5): ", 1, 5)) {
        case 1: runStrengthChecker(); break;
        case 2: runGenerator();       break;
        case 3: runCaesar();          break;
        case 4: runBruteForce();      break;
        case 5:
            cout << "Goodbye! Stay secure.\n";
            running = false;
            break;
        }
    }
    return 0;
}
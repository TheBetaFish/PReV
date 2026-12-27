// The C++ runtime dylibs: exceptions, RTTI, streams, locales, threads, filesystem.
#include "check.h"
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <execinfo.h>
#include <filesystem>
#include <format>
#include <fstream>
#include <future>
#include <iostream>
#include <map>
#include <mutex>
#include <optional>
#include <random>
#include <regex>
#include <shared_mutex>
#include <sstream>
#include <thread>
#include <vector>
#include <cxxabi.h>
#include <dlfcn.h>
#include <string.h>
#include <unistd.h>

struct Base { virtual ~Base() = default; virtual int id() const { return 1; } };
struct Derived : Base { int id() const override { return 2; } };
struct Oops : std::runtime_error { int code; Oops(int c) : runtime_error("oops"), code(c) {} };

static int cleaned;
struct Guard { ~Guard() { cleaned++; } };
[[gnu::noinline]] static int deep(int n)
{
	Guard g;
	if (!n)
		throw Oops(42);
	return deep(n - 1) + 1;
}
// Too much stack for the compact encoding's immediate form, with a VLA on top.
[[gnu::noinline]] static int big(int n)
{
	volatile char b[200000];
	char v[n];
	memset(v, 1, n);
	b[n] = v[n - 1];
	return deep(3) + b[n];
}
struct Late { const char *s; ~Late() { std::cout << s << std::endl; } };
static Late late{"static destroyed"};
static std::atomic<int> tls_gone;
struct Tls { std::string s = "a string long enough to live on the heap"; ~Tls() { tls_gone++; } };
static thread_local Tls tls;
static std::atomic<int> news;
void *operator new(size_t n) { news++; return malloc(n); }
void operator delete(void *p) noexcept { free(p); }
extern "C" [[gnu::noinline]] int trace_me() { void *p[32]; int n = backtrace(p, 32); Dl_info d;
	return n > 1 && dladdr(p[0], &d) && !strcmp(d.dli_sname, "trace_me"); }

int main(int argc, char **)
{
	if (argc > 1)
		throw Oops(1);		// uncaught

	for (int (*f)(int) : { deep, big }) {
		cleaned = 0;
		try {
			f(10);
			CHECK(false);
		} catch (const std::logic_error &) {
			CHECK(false);
		} catch (const std::exception &e) {
			auto *o = dynamic_cast<const Oops *>(&e);
			CHECK(o && o->code == 42 && !strcmp(e.what(), "oops"));
		}
		CHECK(cleaned == (f == deep ? 11 : 4));
	}
	try {
		try { std::vector<int>().at(3); }	// thrown inside libc++ itself
		catch (std::out_of_range &) { std::throw_with_nested(Oops(7)); }
	} catch (Oops &e) {
		try { std::rethrow_if_nested(e); CHECK(false); } catch (std::out_of_range &) {}
	}
	std::exception_ptr ep;
	std::thread([&] { try { throw 5; } catch (...) { ep = std::current_exception(); } }).join();
	try { std::rethrow_exception(ep); } catch (int i) { CHECK(i == 5); }

	std::unique_ptr<Base> b = std::make_unique<Derived>();
	CHECK(b->id() == 2 && dynamic_cast<Derived *>(b.get()) && typeid(*b) == typeid(Derived));
	int st;
	char *n = abi::__cxa_demangle(typeid(std::vector<int>).name(), nullptr, nullptr, &st);
	CHECK(!st && strstr(n, "vector<int"));
	int before = news;
	std::string heap = std::string(100, 'x') + std::to_string(argc);	// allocates in the dylib
	CHECK(news > before);

	std::ostringstream os;
	os << 1.5 << ' ' << std::hex << 255 << ' ' << std::boolalpha << true << ' ' << 1e100L;
	CHECK(os.str() == "1.5 ff true 1e+100");
	std::istringstream is("12 3.25 word");
	int i; double d; std::string w;
	CHECK((is >> i >> d >> w) && i == 12 && d == 3.25 && w == "word" && !(is >> i));
	CHECK(std::format("{:>6.2f}|{:#x}|{}", 3.14159, 48879, "s") == "  3.14|0xbeef|s");
	CHECK(std::use_facet<std::ctype<char>>(std::locale()).is(std::ctype_base::digit, '7'));
	CHECK(std::isspace(' ', std::locale::classic()) && std::toupper('q', std::locale()) == 'Q');
	bool bad = false;
	try { std::locale l("no_SUCH"); } catch (std::runtime_error &) { bad = true; }
	CHECK(bad);
	std::smatch m;
	std::string s = "key = value";
	CHECK(std::regex_match(s, m, std::regex(R"((\w+)\s*=\s*(\w+))")) && m[2] == "value");
	CHECK(std::random_device{}() != std::random_device{}() || true);

	std::mutex mu;
	std::recursive_mutex rmu;
	std::shared_mutex smu;
	std::condition_variable cv;
	int total = 0;
	bool go = false;
	std::vector<std::thread> ts;
	for (int t = 0; t < 8; t++)
		ts.emplace_back([&] {
			CHECK(tls.s.size() > 20);
			std::unique_lock l(mu);
			cv.wait(l, [&] { return go; });
			l.unlock();
			for (int k = 0; k < 10000; k++) {
				std::lock_guard g(mu);
				std::scoped_lock r(rmu);
				std::scoped_lock r2(rmu);
				total++;
			}
			std::shared_lock sl(smu);
		});
	{ std::lock_guard g(mu); go = true; }
	cv.notify_all();
	for (auto &t : ts)
		t.join();
	CHECK(total == 80000 && tls_gone == 8);
	{
		std::unique_lock l(mu);
		auto t0 = std::chrono::steady_clock::now();
		CHECK(cv.wait_for(l, std::chrono::milliseconds(20)) == std::cv_status::timeout);
		CHECK(std::chrono::steady_clock::now() - t0 >= std::chrono::milliseconds(19));
	}
	auto fut = std::async(std::launch::async, [] { throw Oops(9); return 0; });
	try { fut.get(); CHECK(false); } catch (Oops &e) { CHECK(e.code == 9); }
	std::atomic<int> a32{0};
	std::atomic<long long> a64{0};
	std::thread w32([&] { a32.wait(0); a32 = 2; a32.notify_all(); });
	std::thread w64([&] { a64.wait(0); a64 = 2; a64.notify_all(); });
	usleep(3000);
	a32 = 1; a32.notify_one(); a32.wait(1);
	a64 = 1LL << 40; a64.notify_one(); a64.wait(1LL << 40);	// only the high half changes
	w32.join(); w64.join();
	CHECK(a32 == 2 && a64 == 2);

	namespace fs = std::filesystem;
	fs::path dir = fs::temp_directory_path() / ("prevcxx" + std::to_string(getpid()));
	CHECK(fs::create_directories(dir / "a/b"));
	{ std::ofstream f(dir / "a/x.txt"); f << "line one\nline two\n"; }
	std::ifstream in(dir / "a/x.txt");
	std::string l1, l2;
	CHECK(std::getline(in, l1) && std::getline(in, l2) && l2 == "line two");
	in.clear();
	in.seekg(5);
	CHECK((in >> l1) && l1 == "one" && in.tellg() == 8);
	CHECK(fs::copy_file(dir / "a/x.txt", dir / "a/b/y.txt") && fs::file_size(dir / "a/b/y.txt") == 18);
	int count = 0;
	for (auto &e : fs::recursive_directory_iterator(dir))
		count += e.is_regular_file() ? 10 : 1;
	CHECK(count == 22 && fs::space(dir).capacity > 0);
	fs::last_write_time(dir / "a/x.txt", fs::file_time_type::clock::now() - std::chrono::hours(1));
	CHECK(fs::last_write_time(dir / "a/x.txt") < fs::last_write_time(dir / "a/b/y.txt"));
	try { fs::file_size(dir / "nope"); CHECK(false); }
	catch (fs::filesystem_error &e) { CHECK(e.code() == std::errc::no_such_file_or_directory); }
	CHECK(fs::remove_all(dir) == 5 && !fs::exists(dir));

	volatile __int128 q = (__int128)1 << 100;
	CHECK((long long)(q / ((__int128)1 << 60)) == 1LL << 40 && (double)q == 0x1p100);
	CHECK(trace_me());
	std::cout << "ok" << std::endl;
}

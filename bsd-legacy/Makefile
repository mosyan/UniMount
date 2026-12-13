CXX ?= c++
CXXFLAGS ?= -std=c++11 -O2 -Wall -Wextra -Werror

all: unimount-legacy

unimount-legacy: src/main.cpp src/bsd_legacy_core.cpp src/bsd_legacy_core.h
	$(CXX) $(CXXFLAGS) src/main.cpp src/bsd_legacy_core.cpp -o unimount-legacy

test: tests/test_bsd_legacy.cpp src/bsd_legacy_core.cpp src/bsd_legacy_core.h
	$(CXX) $(CXXFLAGS) tests/test_bsd_legacy.cpp src/bsd_legacy_core.cpp -o test_bsd_legacy
	./test_bsd_legacy
	rm -f test_bsd_legacy

clean:
	rm -f unimount-legacy test_bsd_legacy

.PHONY: all test clean

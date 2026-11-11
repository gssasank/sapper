// Smoke target: a small input checker in Go.
package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

func check(s string) bool {
	var a uint32
	for _, b := range []byte(s) {
		a = a*31 + uint32(b)
	}
	return a == 0x5a1e
}

func main() {
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if check(strings.TrimSpace(line)) {
		fmt.Println("accepted")
	} else {
		fmt.Println("rejected")
	}
}

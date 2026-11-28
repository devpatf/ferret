// Command bcrypt prints a bcrypt hash per argument (for the lab's Dex static passwords).
package main

import (
	"fmt"
	"os"

	"golang.org/x/crypto/bcrypt"
)

func main() {
	for _, pw := range os.Args[1:] {
		h, err := bcrypt.GenerateFromPassword([]byte(pw), 10)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(string(h))
	}
}

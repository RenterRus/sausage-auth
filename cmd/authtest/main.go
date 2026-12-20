// Command authtest drives the full sausage-auth flow over gRPC to prove the
// service works end-to-end: Register -> compute TOTP -> LoginOTP -> ValidateToken
// -> RefreshToken. Run with: go run ./cmd/authtest 127.0.0.1:9888
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"time"

	authpb "github.com/RenterRus/sausage-auth/docs/proto/v1"
	"github.com/pquerna/otp/totp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func main() {
	addr := "127.0.0.1:9888"
	if len(os.Args) > 1 {
		addr = os.Args[1]
	}
	ctx := context.Background()

	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	c := authpb.NewAuthServiceClient(conn)

	login := fmt.Sprintf("authtest_%d", time.Now().UnixNano())

	// 1) Register -> get the TOTP setup URL (contains the base32 secret).
	reg, err := c.Register(ctx, &authpb.RegisterRequest{Login: login})
	if err != nil {
		log.Fatalf("Register: %v", err)
	}
	fmt.Println("1. Register:", login, "-> url:", reg.Url)

	// 2) Compute the current TOTP code from the secret in the URL.
	u, err := url.Parse(reg.Url)
	if err != nil {
		log.Fatalf("parse url: %v", err)
	}
	secret := u.Query().Get("secret")
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		log.Fatalf("GenerateCode: %v", err)
	}
	fmt.Println("2. TOTP code:", code)

	// 3) LoginOTP -> tokens.
	loginRes, err := c.LoginOTP(ctx, &authpb.LoginOTPRequest{
		Login:     login,
		UserAgent: "authtest",
		Code:      code,
	})
	if err != nil {
		log.Fatalf("LoginOTP: %v", err)
	}
	fmt.Println("3. LoginOTP -> uuid:", loginRes.Uuid, "| access:", loginRes.Tokens.Access[:24]+"...")

	// 4) ValidateToken -> uuid (this is what event_source will use as user_id).
	val, err := c.ValidateToken(ctx, &authpb.ValidateTokenRequest{Access: loginRes.Tokens.Access})
	if err != nil {
		log.Fatalf("ValidateToken: %v", err)
	}
	fmt.Println("4. ValidateToken -> uuid:", val.Uuid)

	// 5) RefreshToken -> new tokens.
	refreshRes, err := c.RefreshToken(ctx, &authpb.RefreshRequest{
		UserAgent:    "authtest",
		RefreshToken: loginRes.Tokens.Refresh,
	})
	if err != nil {
		log.Fatalf("RefreshToken: %v", err)
	}
	fmt.Println("5. RefreshToken -> new access:", refreshRes.Tokens.Access[:24]+"... uuid:", refreshRes.Uuid)

	// Emit the full login tokens as JSON (for the event_source /auth proxy test).
	fmt.Printf("FULL_JSON {\"access\":\"%s\",\"refresh\":\"%s\",\"uuid\":\"%s\"}\n",
		loginRes.Tokens.Access, loginRes.Tokens.Refresh, loginRes.Uuid)

	fmt.Println("\nAUTH FLOW OK")
	_ = net.Dialer{}
}

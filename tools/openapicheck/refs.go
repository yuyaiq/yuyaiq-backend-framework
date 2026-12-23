package openapicheck

import "strings"

// refContext identifies slots where a key may name data rather than syntax.
// Unclassified slots retain the conservative scan; the OpenAPI loader and
// response compiler, not this preflight, decide which structures are valid.
type refContext uint8

const (
	refUnknown refContext = iota
	refDocument
	refComponents
	refPaths
	refPathItem
	refOperation
	refCallback
	refResponses
	refResponse
	refRequestBody
	refParameter // Parameter and Header share these slots.
	refMedia
	refEncoding
	refExample
	refSchema
	refInfo
	refServer
	refTag
	refLink
	refSecurityScheme
	refOAuthFlows
	refObject // Object with no special children, but with x-* annotations.
)

func safeRefs(value any, context refContext, v31 bool, count *int) error {
	switch m := value.(type) {
	case map[string]any:
		for _, k := range sortedKeys(m) {
			x := m[k]
			if context != refUnknown && strings.HasPrefix(k, "x-") {
				continue
			}
			switch k {
			case "$ref":
				*count++
				if *count > maxRefs {
					return ErrLimit
				}
				ref, ok := x.(string)
				if !ok {
					return ErrReference
				}
				parts := strings.Split(ref, "/")
				if len(parts) != 4 || parts[0] != "#" || parts[1] != "components" || !validComponent(parts[2]) || !validComponent(parts[3]) {
					return ErrReference
				}
				continue
			case "$id", "$schema", "$anchor", "$dynamicAnchor", "$dynamicRef", "$recursiveRef", "$recursiveAnchor", "$vocabulary", "jsonSchemaDialect":
				return ErrProfile
			}
			slot := referenceSlot(context, k, v31)
			switch context {
			case refPaths:
				if strings.HasPrefix(k, "/") {
					slot = refSlot{refSingle, refPathItem}
				}
			case refCallback:
				slot = refSlot{refSingle, refPathItem}
			case refResponses:
				slot = refSlot{refSingle, refResponse}
			}
			switch slot.shape {
			case refData:
				continue
			case refNamed:
				if children, ok := x.(map[string]any); ok {
					for _, name := range sortedKeys(children) {
						if err := safeRefs(children[name], slot.context, v31, count); err != nil {
							return err
						}
					}
					continue
				}
			case refList:
				if children, ok := x.([]any); ok {
					for _, child := range children {
						if err := safeRefs(child, slot.context, v31, count); err != nil {
							return err
						}
					}
					continue
				}
			}
			childContext := refUnknown
			if slot.shape == refSingle {
				childContext = slot.context
			}
			if err := safeRefs(x, childContext, v31, count); err != nil {
				return err
			}
		}
	case []any:
		// An array outside a recognized list slot is scanned conservatively.
		for _, child := range m {
			if err := safeRefs(child, refUnknown, v31, count); err != nil {
				return err
			}
		}
	}
	return nil
}

type refShape uint8

const (
	refSingle refShape = iota
	refNamed
	refList
	refData
)

type refSlot struct {
	shape   refShape
	context refContext
}

func referenceSlot(context refContext, key string, v31 bool) refSlot {
	switch context {
	case refDocument:
		switch key {
		case "paths":
			return refSlot{refSingle, refPaths}
		case "components":
			return refSlot{refSingle, refComponents}
		case "webhooks":
			if v31 {
				return refSlot{refNamed, refPathItem}
			}
		case "info":
			return refSlot{refSingle, refInfo}
		case "externalDocs":
			return refSlot{refSingle, refObject}
		case "servers":
			return refSlot{refList, refServer}
		case "tags":
			return refSlot{refList, refTag}
		}
	case refComponents:
		switch key {
		case "schemas":
			return refSlot{refNamed, refSchema}
		case "responses":
			return refSlot{refNamed, refResponse}
		case "parameters", "headers":
			return refSlot{refNamed, refParameter}
		case "requestBodies":
			return refSlot{refNamed, refRequestBody}
		case "examples":
			return refSlot{refNamed, refExample}
		case "callbacks":
			return refSlot{refNamed, refCallback}
		case "links":
			return refSlot{refNamed, refLink}
		case "securitySchemes":
			return refSlot{refNamed, refSecurityScheme}
		case "pathItems":
			if v31 {
				return refSlot{refNamed, refPathItem}
			}
		}
	case refPathItem:
		switch key {
		case "get", "put", "post", "delete", "options", "head", "patch", "trace":
			return refSlot{refSingle, refOperation}
		case "parameters":
			return refSlot{refList, refParameter}
		case "servers":
			return refSlot{refList, refServer}
		}
	case refOperation:
		switch key {
		case "parameters":
			return refSlot{refList, refParameter}
		case "requestBody":
			return refSlot{refSingle, refRequestBody}
		case "responses":
			return refSlot{refSingle, refResponses}
		case "callbacks":
			return refSlot{refNamed, refCallback}
		case "externalDocs":
			return refSlot{refSingle, refObject}
		case "servers":
			return refSlot{refList, refServer}
		}
	case refResponse, refRequestBody, refParameter, refMedia, refEncoding:
		switch key {
		case "headers":
			if context == refResponse || context == refEncoding {
				return refSlot{refNamed, refParameter}
			}
		case "content":
			if context == refResponse || context == refRequestBody || context == refParameter {
				return refSlot{refNamed, refMedia}
			}
		case "links":
			if context == refResponse {
				return refSlot{refNamed, refLink}
			}
		case "schema", "example", "examples":
			if context == refMedia || context == refParameter {
				switch key {
				case "schema":
					return refSlot{refSingle, refSchema}
				case "example":
					return refSlot{shape: refData}
				case "examples":
					return refSlot{refNamed, refExample}
				}
			}
		case "encoding":
			if context == refMedia {
				return refSlot{refNamed, refEncoding}
			}
		}
	case refInfo:
		if key == "contact" || key == "license" {
			return refSlot{refSingle, refObject}
		}
	case refServer:
		if key == "variables" {
			return refSlot{refNamed, refObject}
		}
	case refTag:
		if key == "externalDocs" {
			return refSlot{refSingle, refObject}
		}
	case refLink:
		if key == "server" {
			return refSlot{refSingle, refServer}
		}
	case refSecurityScheme:
		if key == "flows" {
			return refSlot{refSingle, refOAuthFlows}
		}
	case refOAuthFlows:
		switch key {
		case "implicit", "password", "clientCredentials", "authorizationCode":
			return refSlot{refSingle, refObject}
		}
	case refExample:
		if key == "value" {
			return refSlot{shape: refData}
		}
	case refSchema:
		switch key {
		case "properties":
			return refSlot{refNamed, refSchema}
		case "items", "not", "additionalProperties":
			return refSlot{refSingle, refSchema}
		case "allOf", "anyOf", "oneOf":
			return refSlot{refList, refSchema}
		case "enum", "default", "example":
			return refSlot{shape: refData}
		case "const", "examples":
			if v31 {
				return refSlot{shape: refData}
			}
		case "externalDocs", "xml":
			return refSlot{refSingle, refObject}
		}
	}
	return refSlot{} // Legacy, conservative traversal.
}

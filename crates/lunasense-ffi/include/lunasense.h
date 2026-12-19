#ifndef LUNASENSE_H
#define LUNASENSE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LUNASENSE_OK                     0
#define LUNASENSE_ERR_NULL_PTR          -1
#define LUNASENSE_ERR_INVALID_LEN       -2
#define LUNASENSE_ERR_BUFFER_TOO_SMALL  -3
#define LUNASENSE_ERR_INVALID_STATE     -4
#define LUNASENSE_ERR_INVALID_UTF8      -5
#define LUNASENSE_ERR_INTERNAL_PANIC    -7

#define LUNASENSE_MAX_TREE_NODES        128
#define LUNASENSE_VOCAB_200K_WORDS      3125

typedef struct LunasenseHandle LunasenseHandle;
typedef struct LunasenseDfaHandle LunasenseDfaHandle;

typedef struct {
    uint32_t token;
    int16_t  parent;
    uint8_t  depth;
    uint8_t  origin;
    uint16_t support_count;
    uint16_t span_ord;
} LunasenseDraftTreeNode;

typedef struct {
    uint32_t tokens[4];
    uint8_t  len;
    uint8_t  reserved;
    uint16_t pad16;
    uint32_t confidence_q16;
    uint32_t step_confidences_q16[4];
} LunasenseMtpLookaheadBranch;

typedef struct {
    LunasenseDraftTreeNode nodes[LUNASENSE_MAX_TREE_NODES];
    uint64_t causal_mask_lo[LUNASENSE_MAX_TREE_NODES];
    uint64_t causal_mask_hi[LUNASENSE_MAX_TREE_NODES];
    uint16_t len;
    uint8_t  direct_matched_suffix_len;
    uint8_t  max_depth_reached;
    uint16_t mtp_seed_nodes;
    uint16_t grafted_lookahead_nodes;
} LunasenseGraftedDraftTree;

int32_t lunasense_mtp_graft_propose(
    const LunasenseHandle *handle,
    const char *prompt_utf8,
    size_t prompt_len,
    const uint32_t *prefix_tokens,
    size_t prefix_len,
    const LunasenseMtpLookaheadBranch *mtp_branches,
    size_t mtp_len,
    int64_t current_epoch,
    LunasenseGraftedDraftTree *out_tree
);

int32_t lunasense_dfa_fill_bitmask(
    const LunasenseDfaHandle *dfa,
    const char *prompt_utf8,
    size_t prompt_len,
    uint32_t dfa_state,
    const uint32_t *recent_tokens,
    size_t recent_len,
    uint64_t out_words_3125[LUNASENSE_VOCAB_200K_WORDS]
);

void lunasense_handle_free(LunasenseHandle *handle);
void lunasense_dfa_handle_free(LunasenseDfaHandle *dfa);

#ifdef __cplusplus
}
#endif

#endif /* LUNASENSE_H */

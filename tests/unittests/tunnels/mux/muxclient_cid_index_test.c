/*
 * Covers: muxclient cid index.
 * CTest: waterwall.muxclient_cid_index_unit
 */
#include "MuxClient/structure.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

int main(void)
{
    testCaseSet("muxclient_cid_index_test");
    enum
    {
        kChildren = 4096,
    };
    muxclient_parent_state_t parent_state = {.child_map = mux_child_map_t_init()};
    muxclient_lstate_t       parent       = {.parent_state = &parent_state};
    muxclient_lstate_t      *children     = memoryAllocateZero(sizeof(*children) * kChildren);
    require(children != NULL, "failed to allocate client CID fixture");

    for (uint32_t i = 0; i < kChildren; ++i)
    {
        children[i].is_child      = true;
        children[i].connection_id = (i * 104729U) + 17U;
        muxIndexChild(&parent, &children[i]);
    }
    require(muxChildCount(&parent) == kChildren, "client CID index did not contain every child");
    for (uint32_t i = 0; i < kChildren; ++i)
    {
        require(muxFindChildByConnectionId(&parent, children[i].connection_id) == &children[i],
                "client CID index resolved the wrong child");
    }
    for (uint32_t i = 1; i < kChildren; i += 2)
    {
        muxLeaveConnection(&children[i]);
    }
    require(muxChildCount(&parent) == kChildren / 2, "client CID count drifted after removing alternate children");
    mux_line_t *sibling = parent.child_next;
    for (uint32_t i = kChildren; i != 0; i -= 2)
    {
        require(sibling == &children[i - 2] && muxFindChildByConnectionId(&parent, sibling->connection_id) == sibling,
                "client sibling order and CID index disagree after removals");
        sibling = sibling->child_next;
    }
    require(sibling == NULL, "client retained extra siblings");
    for (uint32_t i = 0; i < kChildren; i += 2)
    {
        muxLeaveConnection(&children[i]);
    }
    require(muxChildCount(&parent) == 0 && parent.child_next == NULL, "client retained a child after all removals");

    mux_child_map_t_drop(&parent_state.child_map);
    memoryFree(children);
    printf("muxclient_cid_index_test: all cases passed\n");
    return 0;
}
